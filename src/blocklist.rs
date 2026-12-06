// pf-tui — blocklist persistente (JSON) de IPs/CIDRs
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Entry {
    /// IP ou CIDR ("1.2.3.4", "10.0.0.0/24")
    pub addr: String,
    /// "manual", "dns:dominio.com", "app:Chrome", ...
    pub origin: String,
    /// Domínio que originou a entrada (para re-resolução)
    pub domain: Option<String>,
    /// "2026-12-04 14:03"
    pub added_at: String,
    pub comment: String,
}

pub struct Store {
    pub path: PathBuf,
    pub entries: Vec<Entry>,
    /// true quando o arquivo não existia (primeira execução)
    pub fresh: bool,
}

fn default_store_path() -> PathBuf {
    if crate::util::uid() == 0 {
        PathBuf::from(crate::install::STORE_DIR).join("blocklist.json")
    } else {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
        PathBuf::from(format!("{home}/.config/pf-panel/blocklist.json"))
    }
}

impl Store {
    pub fn load(path: Option<&str>) -> Store {
        let p = path.map(PathBuf::from).unwrap_or_else(default_store_path);
        let fresh = !p.exists();
        let entries = std::fs::read_to_string(&p)
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<Entry>>(&s).ok())
            .unwrap_or_default();
        Store { path: p, entries, fresh }
    }

    pub fn save(&self) -> anyhow::Result<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&self.path, serde_json::to_string_pretty(&self.entries)?)?;
        Ok(())
    }

    pub fn contains(&self, addr: &str) -> bool {
        self.entries.iter().any(|e| e.addr == addr)
    }

    pub fn remove(&mut self, addr: &str) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| e.addr != addr);
        self.entries.len() != before
    }

    /// Remove da lista salva toda entrada em faixa reservada (0/8, 10/8,
    /// 192.168/16, 224/3, ...). Devolve quantas saíram. Bloqueá-las derruba
    /// a rede do próprio usuário (roteador, DNS, mDNS, AirDrop) — a firehol
    /// level1 trouxe algumas e elas ficavam na lista para sempre.
    pub fn remove_reserved(&mut self) -> usize {
        let before = self.entries.len();
        self.entries.retain(|e| !crate::util::is_reserved(&e.addr));
        before - self.entries.len()
    }
}
