// pf-tui — wrappers em torno do pfctl do macOS
use anyhow::Result;
use std::collections::HashSet;

use crate::util;

/// Nome da tabela PF gerenciada pela ferramenta.
pub const TABLE: &str = "pfpanel_block";
/// Tabela de exceções (whitelist): IPs aqui NUNCA são bloqueados — o anchor
/// tem regras `pass quick` para ela ANTES dos `block quick`.
pub const ALLOW: &str = "pfpanel_allow";
/// Nome do anchor PF do pf-tui. TODA operação de tabela (add/delete/show/flush)
/// usa `-a pf.panel`: sem isso os IPs caem na tabela GLOBAL do ruleset
/// principal, que nenhuma regra nossa lê — e o bloqueio não valia nada.
pub const ANCHOR: &str = "pf.panel";

pub struct PfInfo {
    pub enabled: bool,
    pub status_line: String,
    pub total_states: u64,
    pub counters: Vec<(String, u64)>,
    pub error: Option<String>,
}

/// Consulta `pfctl -s info`; nunca falha — devolve o erro para a UI exibir.
pub fn refresh() -> PfInfo {
    match util::run("pfctl", &["-s", "info"]) {
        Ok(out) => parse_info(&out),
        Err(e) => PfInfo {
            enabled: false,
            status_line: "desconhecido".into(),
            total_states: 0,
            counters: vec![],
            error: Some(e.to_string()),
        },
    }
}

fn parse_info(out: &str) -> PfInfo {
    let mut info = PfInfo {
        enabled: false,
        status_line: String::new(),
        total_states: 0,
        counters: vec![],
        error: None,
    };
    for line in out.lines() {
        let l = line.trim();
        if l.starts_with("Status:") {
            info.enabled = l.contains("Enabled");
            let base = l
                .trim_start_matches("Status:")
                .trim()
                .trim_end_matches(&[':', ' '])
                .trim_start_matches("Enabled")
                .trim_start_matches("Disabled")
                .trim()
                .to_string();
            if info.enabled {
                info.status_line = format!("ativo {base}");
            } else {
                info.status_line = format!("inativo {base}");
            }
        }
        if l.contains("Total States") {
            if let Some(n) = l.split_whitespace().last().and_then(|s| s.parse::<u64>().ok()) {
                info.total_states = n;
            }
        }
        // Linhas de contadores no formato "    Nome 123"
        if line.starts_with("    ") {
            let t: Vec<&str> = l.split_whitespace().collect();
            if t.len() == 2 {
                if let Ok(n) = t[1].parse::<u64>() {
                    info.counters.push((t[0].to_string(), n));
                }
            }
        }
    }
    info
}

/// Membros atuais da tabela <pfpanel_block> DO ANCHOR (é ela que as regras leem).
pub fn table_members() -> Result<HashSet<String>> {
    let out = util::run("pfctl", &["-a", ANCHOR, "-t", TABLE, "-T", "show"])?;
    Ok(out
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect())
}

/// Adiciona um endereço à tabela do anchor (cria a tabela se necessário).
/// Faixas reservadas (LAN/loopback/multicast) são RECUSADAS: bloqueá-las
/// derruba o roteador, o DNS e a rede do próprio usuário.
pub fn table_add(addr: &str) -> Result<String> {
    if util::is_reserved(addr) {
        anyhow::bail!("faixa reservada (LAN/loopback/multicast), não bloqueada: {addr}");
    }
    match util::run("pfctl", &["-a", ANCHOR, "-t", TABLE, "-T", "add", addr]) {
        Ok(out) => Ok(out),
        Err(e) => {
            let s = e.to_string();
            if s.contains("already in table") {
                Ok(s)
            } else {
                Err(e)
            }
        }
    }
}

/// Remove um endereço da tabela do anchor.
pub fn table_delete(addr: &str) -> Result<String> {
    match util::run("pfctl", &["-a", ANCHOR, "-t", TABLE, "-T", "delete", addr]) {
        Ok(out) => Ok(out),
        Err(e) => {
            let s = e.to_string();
            if s.contains("no match") || s.contains("no entries") {
                Ok(s)
            } else {
                Err(e)
            }
        }
    }
}

/// Esvazia a tabela do anchor (não remove o `persist` nem o arquivo salvo).
pub fn flush_table() -> Result<String> {
    util::run("pfctl", &["-a", ANCHOR, "-t", TABLE, "-T", "flush"])
}

/// Liga/desliga o PF inteiro (pfctl -e / -d).
pub fn set_enabled(on: bool) -> Result<String> {
    let flag = if on { "-e" } else { "-d" };
    util::run("pfctl", &[flag])
}

/// Estados ativos (`pfctl -ss`).
pub fn states() -> Result<Vec<String>> {
    let out = util::run("pfctl", &["-ss"])?;
    Ok(out
        .lines()
        .map(|l| l.trim_end().to_string())
        .filter(|l| !l.trim().is_empty())
        .collect())
}

/// Destrói os estados ativos envolvendo `ip` (`pfctl -k <ip>`) — mata as
/// conexões TCP já estabelecidas nos dois sentidos. Para o bloqueio valer na
/// hora: `b` bloqueia sessões NOVAS, `k` derruba as que já estavam abertas.
pub fn kill_states(ip: &str) -> Result<String> {
    util::run("pfctl", &["-k", ip])
}

/// Membros atuais da tabela de exceções <pfpanel_allow> (do anchor).
pub fn allow_members() -> Result<HashSet<String>> {
    let out = util::run("pfctl", &["-a", ANCHOR, "-t", ALLOW, "-T", "show"])?;
    Ok(out
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect())
}

/// Adiciona um IP à tabela de exceções (vence os block por causa das regras
/// `pass quick` que vêm antes no anchor).
pub fn allow_add(addr: &str) -> Result<String> {
    match util::run("pfctl", &["-a", ANCHOR, "-t", ALLOW, "-T", "add", addr]) {
        Ok(out) => Ok(out),
        Err(e) => {
            let s = e.to_string();
            if s.contains("already in table") {
                Ok(s)
            } else {
                Err(e)
            }
        }
    }
}

/// Remove um IP da tabela de exceções.
pub fn allow_delete(addr: &str) -> Result<String> {
    match util::run("pfctl", &["-a", ANCHOR, "-t", ALLOW, "-T", "delete", addr]) {
        Ok(out) => Ok(out),
        Err(e) => {
            let s = e.to_string();
            if s.contains("no match") || s.contains("no entries") {
                Ok(s)
            } else {
                Err(e)
            }
        }
    }
}

/// Regras ativas (`pfctl -sr`).
pub fn rules() -> Result<Vec<String>> {
    let out = util::run("pfctl", &["-sr"])?;
    Ok(out.lines().map(|l| l.to_string()).collect())
}

/// Verifica se o anchor está instalado E ATIVO: o arquivo existe E
/// `pfctl -s rules` mostra a chamada `anchor "pf.panel"` — sem a linha
/// `anchor "pf.panel"` no pf.conf, as regras são carregadas mas NUNCA
/// avaliadas (o caso "bloqueio ativo na tela, zero efeito na rede").
/// Sem root, `pfctl -sr` falha e devolvemos false: a tela mostra a verdade.
pub fn anchor_installed() -> bool {
    std::path::Path::new(crate::install::ANCHOR_PATH).exists()
        && rules()
            .map(|r| r.iter().any(|l| l.trim().starts_with("anchor \"pf.panel\"")))
            .unwrap_or(false)
}
