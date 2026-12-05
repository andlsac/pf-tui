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
}
