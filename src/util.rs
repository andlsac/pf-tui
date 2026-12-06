// pf-tui — utilitários de execução de comandos e helpers
use anyhow::Result;
use std::net::IpAddr;

/// Executa um comando e retorna o stdout; em falha, retorna o stderr como erro.
pub fn run(cmd: &str, args: &[&str]) -> Result<String> {
    let out = std::process::Command::new(cmd)
        .args(args)
        .output()
        .map_err(|e| anyhow::anyhow!("não foi possível executar '{cmd}': {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if !out.status.success() {
        let msg = if stderr.is_empty() { stdout.clone() } else { stderr.clone() };
        return Err(anyhow::anyhow!("{msg}"));
    }
    Ok(stdout)
}

/// UID do usuário atual (via `id -u`).
pub fn uid() -> u32 {
    run("id", &["-u"])
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(1000)
}

/// Valida se a string é um IP (v4/v6) ou CIDR válido.
pub fn is_ip_or_cidr(s: &str) -> bool {
    if let Some((ip, prefix)) = s.split_once('/') {
        let parsed = match ip.trim().parse::<IpAddr>() {
            Ok(p) => p,
            Err(_) => return false,
        };
        return match prefix.trim().parse::<u8>() {
            Ok(p) => match parsed {
                IpAddr::V4(_) => p <= 32,
                IpAddr::V6(_) => p <= 128,
            },
            Err(_) => false,
        };
    }
    s.trim().parse::<IpAddr>().is_ok()
}

/// Extrai o IP de um endpoint "1.2.3.4:443" ou "[::1]:443".
pub fn ip_from_endpoint(e: &str) -> Option<String> {
    if let Some(rest) = e.trim().strip_prefix('[') {
        rest.split(']').next().map(|s| s.to_string())
    } else {
        e.trim().rsplit_once(':').map(|(h, _)| h.to_string())
    }
}

/// True se o IP/CIDR (IPv4) cai numa faixa reservada/privada: 0/8, 10/8,
/// 100.64/10 (CGNAT), 127/8, 169.254/16, 172.16/12, 192.168/16 e 224/3
/// (multicast + reservado). Bloquear essas faixas derruba a LAN, o roteador
/// e o DNS do próprio usuário — a firehol_level1 também contém algumas,
/// por isso toda via de aplicação filtra com isto. IPv6 não é coberto.
/// (Retrocompatível com entradas antigas salvas na blocklist.)
pub fn is_reserved(s: &str) -> bool {
    const RESERVED: [(u32, u32); 8] = [
        (0x0000_0000, 8), (0x0A00_0000, 8), (0x6440_0000, 10), (0x7F00_0000, 8),
        (0xA9FE_0000, 16), (0xAC10_0000, 12), (0xC0A8_0000, 16), (0xE000_0000, 3),
    ];
    let (ip, prefix) = s.trim().split_once('/').unwrap_or((s.trim(), "32"));
    let (Ok(ip), Ok(prefix)) = (ip.parse::<std::net::Ipv4Addr>(), prefix.parse::<u32>()) else {
        return false;
    };
    let ip = u32::from(ip);
    RESERVED.iter().any(|&(net, bits)| {
        let m = prefix.min(bits);
        let mask = if m == 0 { 0 } else { u32::MAX << (32 - m) };
        ip & mask == net & mask
    })
}

/// True se o IP cai dentro de "base/prefixo" (CIDR). Entrada sem '/' conta
/// como IP exato (/32 ou /128); famílias diferentes (v4 vs v6) não casam.
/// Qualquer erro de parse devolve false (nunca bloqueia "por acidente").
pub fn cidr_contains(cidr: &str, ip: &IpAddr) -> bool {
    let (base, prefix) = cidr.trim().split_once('/').unwrap_or((cidr.trim(), ""));
    let Ok(base) = base.parse::<IpAddr>() else { return false };
    match (base, ip) {
        (IpAddr::V4(b), IpAddr::V4(i)) => {
            let bits = if prefix.is_empty() {
                32
            } else {
                match prefix.trim().parse::<u32>() {
                    Ok(p) if p <= 32 => p,
                    _ => return false,
                }
            };
            let m = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
            u32::from(b) & m == u32::from(*i) & m
        }
        (IpAddr::V6(b), IpAddr::V6(i)) => {
            let bits = if prefix.is_empty() {
                128
            } else {
                match prefix.trim().parse::<u32>() {
                    Ok(p) if p <= 128 => p,
                    _ => return false,
                }
            };
            let m = if bits == 0 { 0 } else { u128::MAX << (128 - bits) };
            u128::from(b) & m == u128::from(*i) & m
        }
        _ => false,
    }
}

/// True se algum membro do conjunto cobre o IP (igualdade exata OU CIDR).
/// Serve para as tabelas do PF (block/allow), que guardam IP solto e CIDR.
pub fn set_covers(set: &std::collections::HashSet<String>, ip: &str) -> bool {
    if set.contains(ip) {
        return true;
    }
    match ip.trim().parse::<IpAddr>() {
        Ok(addr) => set.iter().any(|e| cidr_contains(e, &addr)),
        Err(_) => false,
    }
}

/// Timestamp curto para exibição/armazenamento.
pub fn now() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valida_ips_e_cidr() {
        assert!(is_ip_or_cidr("1.2.3.4"));
        assert!(is_ip_or_cidr("10.0.0.0/24"));
        assert!(is_ip_or_cidr("::1"));
        assert!(is_ip_or_cidr("2001:db8::/32"));
        assert!(!is_ip_or_cidr("1.2.3.4/33"));
        assert!(!is_ip_or_cidr("example.com"));
        assert!(!is_ip_or_cidr("1.2.3.999"));
    }

    #[test]
    fn extrai_ip_de_endpoints() {
        assert_eq!(ip_from_endpoint("93.184.216.34:443").unwrap(), "93.184.216.34");
        assert_eq!(ip_from_endpoint("[::1]:443").unwrap(), "::1");
        assert!(ip_from_endpoint("sem-porta").is_none());
    }

    #[test]
    fn detecta_faixas_reservadas() {
        // as 8 faixas clássicas que derrubam a rede do usuário
        assert!(is_reserved("0.0.0.0/8"));
        assert!(is_reserved("10.0.0.0/8"));
        assert!(is_reserved("10.0.0.37")); // IP dentro da faixa, sem CIDR
        assert!(is_reserved("100.64.0.0/10"));
        assert!(is_reserved("127.0.0.0/8"));
        assert!(is_reserved("169.254.0.0/16"));
        assert!(is_reserved("172.16.0.0/12"));
        assert!(is_reserved("192.168.0.0/16"));
        assert!(is_reserved("192.168.1.1/32")); // host da LAN
        assert!(is_reserved("224.0.0.0/3"));
        assert!(is_reserved("239.255.255.255")); // fim do 224/3
        // público comum
        assert!(!is_reserved("8.8.8.8"));
        assert!(!is_reserved("1.2.3.4"));
        assert!(!is_reserved("17.253.144.10"));
        assert!(!is_reserved("23.0.0.5"));
        // CIDR público parcialmente sobreposto a nada: 1.0.0.0/8 não é reservado aqui
        assert!(!is_reserved("1.0.0.0/8"));
        // IPv6 não é coberto (devolve false; reservado v6 não é bloqueável via lista)
        assert!(!is_reserved("::1"));
        assert!(!is_reserved("fe80::1"));
        assert!(!is_reserved("2001:db8::/32"));
    }

    #[test]
    fn cidr_cobre_ip() {
        let v4 = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(cidr_contains("8.8.8.0/24", &v4("8.8.8.8")));
        assert!(cidr_contains("8.8.8.0/24", &v4("8.8.8.0")));
        assert!(cidr_contains("8.8.8.0/24", &v4("8.8.8.255")));
        assert!(!cidr_contains("8.8.8.0/24", &v4("8.8.9.1")));
        assert!(!cidr_contains("8.8.8.0/24", &v4("8.8.9.255")));
        // sem '/': IP exato
        assert!(cidr_contains("1.2.3.4", &v4("1.2.3.4")));
        assert!(!cidr_contains("1.2.3.4", &v4("1.2.3.5")));
        // /0 cobre tudo (v4), prefixo inválido não
        assert!(cidr_contains("0.0.0.0/0", &v4("200.1.2.3")));
        assert!(!cidr_contains("1.2.3.0/33", &v4("1.2.3.4")));
        // família diferente não casa
        assert!(!cidr_contains("8.8.8.0/24", &v4("::1")));
        assert!(!cidr_contains("2001:db8::/32", &v4("8.8.8.8")));
        // IPv6
        assert!(cidr_contains("2001:db8::/32", &v4("2001:db8::1")));
        assert!(!cidr_contains("2001:db8::/32", &v4("2001:db9::1")));
        assert!(cidr_contains("::1", &v4("::1")));
        // lixo nunca cobre
        assert!(!cidr_contains("não é ip", &v4("8.8.8.8")));
        assert!(!cidr_contains("", &v4("8.8.8.8")));
    }

    #[test]
    fn conjunto_cobre_ip_exato_e_cidr() {
        let mut set = std::collections::HashSet::new();
        assert!(!set_covers(&set, "8.8.8.8"));
        set.insert("8.8.8.8".to_string());
        assert!(set_covers(&set, "8.8.8.8"));
        assert!(!set_covers(&set, "8.8.8.9"));
        // um CIDR na tabela cobre o IP da conexão
        set.insert("1.2.3.0/24".to_string());
        assert!(set_covers(&set, "1.2.3.77"));
        assert!(!set_covers(&set, "1.2.4.1"));
        // entrada não-IP não derruba nada
        set.insert("lixo".to_string());
        assert!(set_covers(&set, "1.2.3.77"));
        assert!(!set_covers(&set, "não-ip"));
    }
}
