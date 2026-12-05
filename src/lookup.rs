// pf-tui — resolução DNS (forward e reverso) via comando `host` (nativo do macOS)
use std::net::IpAddr;

use crate::util;

pub struct DnsReply {
    pub lines: Vec<String>,
    pub ips: Vec<String>,
}

/// Resolve um domínio (A/AAAA + PTR) ou um IP (PTR). Síncrono — chamar de outra thread.
pub fn resolve(query: &str) -> Result<DnsReply, String> {
    let q = query.trim();
    if q.is_empty() {
        return Err("consulta vazia".into());
    }
    let mut reply = DnsReply { lines: vec![], ips: vec![] };

    // IP direto → apenas reverso
    if let Ok(ip) = q.parse::<IpAddr>() {
        reply.ips.push(ip.to_string());
        reply.lines.push(format!("A (direta)    {ip} — o IP que você digitou"));
        match reverse_names(&ip.to_string()) {
            Ok(names) if !names.is_empty() => {
                for n in names {
                    reply.lines.push(format!("PTR (reverso) {n} — nome publicado para este IP"));
                }
            }
            _ => reply.lines.push("PTR (reverso) (sem registro reverso — o dono do IP não publicou nome; é comum e não é erro. Glossário: F2)".into()),
        }
        return Ok(reply);
    }

    // Domínio → A/AAAA
    let out = util::run("host", &[q])
        .map_err(|e| format!("comando 'host' indisponível ou falhou ({e})"))?;

    for line in out.lines() {
        let l = line.trim();
        if let Some(ip) = l.split("has address").nth(1).map(|s| s.trim()) {
            reply.ips.push(ip.to_string());
            reply.lines.push(format!("A (direta)    {ip}"));
        } else if let Some(ip) = l.split("has IPv6 address").nth(1).map(|s| s.trim()) {
            reply.ips.push(ip.to_string());
            reply.lines.push(format!("AAAA (direta IPv6) {ip}"));
        } else if l.contains("mail is handled") {
            reply.lines.push(format!("MX   {l}"));
        }
    }

    if reply.ips.is_empty() {
        if out.contains("not found") || out.contains("has no") || out.contains("no A") {
            return Err(format!("'{q}' não encontrado"));
        }
        return Err(format!("sem endereços A/AAAA para '{q}'"));
    }

    // PTR dos primeiros IPs (limitado para não travar)
    for ip in reply.ips.iter().take(4) {
        match reverse_names(ip) {
            Ok(names) if !names.is_empty() => {
                for n in names {
                    reply.lines.push(format!("PTR (reverso) {n}"));
                }
            }
            _ => reply.lines.push(format!(
                "PTR (reverso) {ip}: sem registro reverso — o dono do IP não publicou nome (comum, não é erro; veja F2)"
            )),
        }
    }
    Ok(reply)
}

/// Nomes (PTR) de um IP.
pub fn reverse_names(ip: &str) -> Result<Vec<String>, String> {
    let out = util::run("host", &[ip]).map_err(|e| e.to_string())?;
    let mut names = vec![];
    for line in out.lines() {
        if let Some(idx) = line.find("domain name pointer") {
            let n = line[idx + "domain name pointer".len()..]
                .trim()
                .trim_end_matches('.')
                .to_string();
            if !n.is_empty() {
                names.push(n);
            }
        }
    }
    Ok(names)
}

/// Servidores DNS configurados no sistema (scutil --dns). Usado pelo teste de
/// vazamento (tecla L na aba DNS): mostra PARA ONDE suas consultas estão indo.
pub fn resolvers() -> Vec<String> {
    let out = match util::run("scutil", &["--dns"]) {
        Ok(o) => o,
        Err(_) => return vec![],
    };
    let mut seen = vec![];
    for line in out.lines() {
        let l = line.trim();
        if let Some(r) = l.strip_prefix("nameserver[0]") {
            if let Some(ip) = r.split("=>").nth(1) {
                let ip = ip.trim();
                if !ip.is_empty() && !seen.contains(&ip.to_string()) {
                    seen.push(ip.to_string());
                }
            }
        }
    }
    seen
}
