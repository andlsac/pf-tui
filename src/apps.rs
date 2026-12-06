// pf-tui — conexões por app (estilo Wiretap) via `lsof`
use anyhow::Result;
use std::collections::HashMap;
use std::net::IpAddr;

use crate::util;

#[derive(Clone, Debug)]
pub struct Conn {
    pub remote: String, // "93.184.216.34:443"
    #[allow(dead_code)]
    pub local: String,  // "192.168.1.5:52300"
    pub state: String,  // "ESTABLISHED", "TIME_WAIT", ...
}

#[derive(Clone, Debug)]
pub struct AppRow {
    pub name: String,
    pub pid: String,
    pub conns: Vec<Conn>,
    /// Caminho completo do executável (via `ps -o comm=`); vazio se desconhecido.
    pub path: String,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Rating {
    /// Daemon/serviço conhecido do macOS
    System,
    /// Destino na própria máquina ou rede local (loopback, LAN)
    Local,
    /// Porta de destino comum (https/http/dns/push)
    Normal,
    /// Porta incomum — vale inspecionar antes de bloquear
    Attention,
}

impl Rating {
    pub fn label(&self) -> &'static str {
        match self {
            Rating::System => "sistema",
            Rating::Local => "local",
            Rating::Normal => "normal",
            Rating::Attention => "atenção",
        }
    }
}

/// Processos do sistema (Apple) que falam com a rede por padrão.
const SYSTEM_PROCS: &[&str] = &[
    "mDNSResponder", "apsd", "cloudd", "nsurlsessiond", "nsurlstoraged", "trustd",
    "identityservicesd", "syncdefaultsd", "coreservicesd", "networkserviceproxy",
    "configd", "airportd", "bluetoothd", "sharingd", "findmydeviced", "remoted",
    "awdd", "secserviced",
];

/// Portas de destino consideradas "de praxe".
const COMMON_PORTS: &[u16] = &[443, 80, 53, 5223, 123];

/// Porta → nome do serviço conhecido. Serve para você entender O QUE a
/// conexão está fazendo (ex.: :443 = HTTPS, :5353 = mDNS/Bonjour).
const SERVICES: &[(&str, &str)] = &[
    ("20", "ftp"), ("21", "ftp"), ("22", "ssh"), ("23", "telnet"),
    ("25", "smtp"), ("53", "dns"), ("67", "dhcp"), ("68", "dhcp"),
    ("80", "http"), ("110", "pop3"), ("123", "ntp"), ("137", "netbios"),
    ("143", "imap"), ("161", "snmp"), ("194", "irc"), ("389", "ldap"),
    ("443", "https"), ("445", "smb"), ("465", "smtps"), ("548", "afp"),
    ("554", "rtsp"), ("587", "smtp-envio"), ("631", "impressora"),
    ("993", "imaps"), ("995", "pop3s"), ("1080", "socks"),
    ("1194", "openvpn"), ("1723", "pptp-vpn"), ("1900", "ssdp"),
    ("1935", "rtmp"), ("3306", "mysql"), ("3389", "rdp"),
    ("3478", "stun/webrtc"), ("3690", "svn"), ("5060", "sip"),
    ("5223", "push-apple"), ("5228", "push-google"), ("5353", "mdns"),
    ("5432", "postgres"), ("5900", "vnc"), ("6379", "redis"),
    ("7000", "airplay"), ("8080", "http-alt"), ("8443", "https-alt"),
    ("9100", "impressora"), ("9418", "git"), ("27017", "mongodb"),
    ("51820", "wireguard"), ("1646", "rdp"),
];

/// Nome do serviço de uma porta; "?" quando não é conhecida.
pub fn service_name(port: u16) -> &'static str {
    let p = port.to_string();
    SERVICES
        .iter()
        .find(|(n, _)| *n == p)
        .map(|(_, s)| *s)
        .unwrap_or("?")
}

/// Extrai a porta de um endpoint "1.2.3.4:443" ou "[::1]:443".
pub fn port_of(remote: &str) -> Option<u16> {
    let after_bracket = remote.trim().strip_prefix('[').and_then(|r| r.split("]:").nth(1));
    let port = match after_bracket {
        Some(p) => p,
        None => remote.trim().rsplit_once(':')?.1,
    };
    port.parse().ok()
}

/// True se o IP é loopback/link-local/rede local (bloquear costuma ser inútil ou perigoso).
pub fn is_local_ip(ip: &str) -> bool {
    match ip.trim().parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_broadcast() || v4.is_unspecified(),
        Ok(IpAddr::V6(v6)) => {
            v6.is_loopback() || (v6.segments()[0] & 0xffc0) == 0xfe80 || (v6.segments()[0] & 0xfe00) == 0xfc00 || v6.is_unspecified()
        }
        Err(_) => false,
    }
}

/// Heurística de avaliação de uma conexão (não é threat intelligence!).
pub fn classify(app: &str, remote: &str) -> Rating {
    if let Some(ip) = util::ip_from_endpoint(remote) {
        if is_local_ip(&ip) {
            return Rating::Local;
        }
    }
    if SYSTEM_PROCS.iter().any(|p| app.eq_ignore_ascii_case(p)) {
        return Rating::System;
    }
    match port_of(remote) {
        Some(p) if COMMON_PORTS.contains(&p) => Rating::Normal,
        _ => Rating::Attention,
    }
}

/// PID → caminho completo do executável, numa única chamada de `ps`.
/// É o "caminho" que o mapa de conexões mostra ao lado de cada app.
pub fn proc_paths() -> HashMap<String, String> {
    let mut m = HashMap::new();
    if let Ok(out) = util::run("ps", &["-axo", "pid=,comm="]) {
        for line in out.lines() {
            let t = line.trim_start();
            let Some(sp) = t.find(' ') else { continue };
            let (pid, rest) = t.split_at(sp);
            let path = rest.trim();
            if !pid.is_empty() && pid.chars().all(|c| c.is_ascii_digit()) && !path.is_empty() {
                m.insert(pid.to_string(), path.to_string());
            }
        }
    }
    m
}

/// Snapshot das conexões de rede por processo (somente conexões com destino remoto).
pub fn snapshot() -> Result<Vec<AppRow>> {
    let out = match util::run("lsof", &["-n", "-P", "-i", "+c", "0", "-w"]) {
        Ok(o) => o,
        // lsof sai com código 1 e saída vazia quando não há conexões — não é erro
        Err(e) if e.to_string().trim().is_empty() => return Ok(vec![]),
        Err(e) => return Err(e),
    };
    let mut order: Vec<(String, String)> = vec![];
    let mut map: HashMap<(String, String), Vec<Conn>> = HashMap::new();

    for (i, line) in out.lines().enumerate() {
        if i == 0 || line.trim().is_empty() {
            continue; // cabeçalho
        }
        let t: Vec<&str> = line.split_whitespace().collect();
        if t.len() < 9 {
            continue;
        }
        let name = t[0].to_string();
        let pid = t[1].to_string();
        let name_field = t[8];
        if let Some((local, remote)) = name_field.split_once("->") {
            let state = if t.len() > 9 {
                t[9..].join(" ").trim_matches(|c| c == '(' || c == ')').to_string()
            } else {
                String::new()
            };
            let key = (name, pid);
            if !map.contains_key(&key) {
                order.push(key.clone());
            }
            map.entry(key).or_default().push(Conn {
                remote: remote.to_string(),
                local: local.to_string(),
                state,
            });
        }
    }

    // caminho do executável de cada pid (uma chamada de `ps` só)
    let paths = proc_paths();
    Ok(order
        .into_iter()
        .filter_map(|k| {
            let conns = map.remove(&k)?;
            let path = paths.get(&k.1).cloned().unwrap_or_default();
            Some(AppRow { name: k.0, pid: k.1, conns, path })
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nomes_de_servico() {
        assert_eq!(service_name(443), "https");
        assert_eq!(service_name(53), "dns");
        assert_eq!(service_name(5353), "mdns");
        assert_eq!(service_name(5223), "push-apple");
        assert_eq!(service_name(9999), "?");
    }

    #[test]
    fn extrai_portas() {
        assert_eq!(port_of("1.2.3.4:443"), Some(443));
        assert_eq!(port_of("[::1]:443"), Some(443));
        assert_eq!(port_of("1.2.3.4"), None);
    }

    #[test]
    fn classifica_locais_e_sistema() {
        assert_eq!(classify("Foo", "192.168.1.10:8000"), Rating::Local);
        assert_eq!(classify("Foo", "127.0.0.1:9000"), Rating::Local);
        assert_eq!(classify("Foo", "[fe80::1]:22"), Rating::Local);
        assert_eq!(classify("apsd", "1.2.3.4:5223"), Rating::System); // daemon Apple
        assert_eq!(classify("Foo", "[fd00::5]:8080"), Rating::Local);
    }

    #[test]
    fn classifica_portas_comuns() {
        assert_eq!(classify("firefox", "1.2.3.4:443"), Rating::Normal);
        assert_eq!(classify("curl", "93.184.216.34:80"), Rating::Normal);
        assert_eq!(classify("node", "1.2.3.4:9999"), Rating::Attention);
        assert_eq!(classify("ssh", "1.2.3.4:22"), Rating::Attention);
    }

    #[test]
    fn sistema_daemons() {
        assert_eq!(classify("mDNSResponder", "17.253.144.10:443"), Rating::System);
        assert_eq!(classify("cloudd", "1.2.3.4:53"), Rating::System);
    }
}
