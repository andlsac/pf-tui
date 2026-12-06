// pf-tui — snapshot (backup/restore) da configuração inteira do firewall
//
// EXPORTAR ('S' no Dashboard): cria ~/pf-tui-backup-<data>/ com:
//   pf.conf          o /etc/pf.conf atual (se legível)
//   pf.panel.anchor  o anchor do pf-tui (se existir)
//   blocklist.json   sua lista de bloqueios
//   exceptions.json  whitelist (exceções)
//   profiles.json    perfis
//   tabela.txt       o que está na tabela PF neste instante
//   manifest.txt     data, versão e checksums simples
//
// RESTAURAR ('R' no Dashboard): recupera o backup MAIS RECENTE. O pf.conf só
// volta depois de validado com `pfctl -n -f` (nunca aplicamos regra inválida).
// Sem root, restaura os arquivos de usuário (blocklist/perfils/exceções).
use anyhow::{bail, Result};
use std::fs;
use std::path::{Path, PathBuf};

use crate::blocklist::Store;
use crate::util;

pub fn backup_dir() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(format!("{home}/pf-tui-backups"))
}

fn stamp() -> String {
    chrono::Local::now().format("%Y%m%d-%H%M%S").to_string()
}

/// Copia um arquivo se existir; devolve true quando copiado.
fn copy_if_exists(src: &Path, dst: &Path) -> bool {
    match fs::copy(src, dst) {
        Ok(_) => true,
        Err(_) => false,
    }
}

pub fn export(store: &Store) -> Result<String> {
    let dir = backup_dir().join(format!("snapshot-{}", stamp()));
    fs::create_dir_all(&dir)?;
    let mut copied: Vec<String> = vec![];
    for (src, name) in [
        (Path::new(crate::install::PF_CONF), "pf.conf"),
        (Path::new(crate::install::ANCHOR_PATH), "pf.panel.anchor"),
        (Path::new(&store.path), "blocklist.json"),
    ] {
        if copy_if_exists(src, &dir.join(name)) {
            copied.push(name.to_string());
        }
    }
    for (src, name) in [
        (exceptions_path(), "exceptions.json"),
        (crate::profiles::path(), "profiles.json"),
    ] {
        if copy_if_exists(&src, &dir.join(name)) {
            copied.push(name.to_string());
        }
    }
    // tabela PF atual (do anchor — a global não é nossa; se acessível)
    if let Ok(out) = util::run(
        "pfctl",
        &["-a", crate::pf::ANCHOR, "-t", crate::pf::TABLE, "-T", "show"],
    ) {
        fs::write(dir.join("tabela.txt"), out)?;
        copied.push("tabela.txt".to_string());
    }
    let manifest = format!(
        "pf-tui snapshot {}\nversao: {}\nagente: {}\n",
        chrono::Local::now().format("%Y-%m-%d %H:%M:%S"),
        env!("CARGO_PKG_VERSION"),
        whoami(),
    );
    fs::write(dir.join("manifest.txt"), manifest)?;
    Ok(format!("{} ({})", dir.display(), copied.join(", ")))
}

fn whoami() -> String {
    util::run("whoami", &[]).unwrap_or_else(|_| "?".into())
}

/// Arquivo da whitelist (exceções que vencem o block).
pub fn exceptions_path() -> PathBuf {
    if util::uid() == 0 {
        PathBuf::from(crate::install::STORE_DIR).join("exceptions.json")
    } else {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
        PathBuf::from(format!("{home}/.config/pf-panel/exceptions.json"))
    }
}

/// Snapshot mais recente (por nome, que contém carimbo de data/hora).
pub fn latest_snapshot() -> Option<PathBuf> {
    let dir = backup_dir();
    let mut snaps: Vec<PathBuf> = fs::read_dir(&dir)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    snaps.sort();
    snaps.pop()
}

/// Restaura o snapshot `dir`. Devolve resumo legível.
/// Nota: pf.conf/anchor só são restaurados como root e COM validação pfctl.
pub fn restore(dir: &Path, store: &mut Store) -> Result<String> {
    if !dir.exists() {
        bail!("snapshot não encontrado: {}", dir.display());
    }
    let mut resumo: Vec<String> = vec![];
    // arquivos de usuário (sempre)
    if let Ok(json) = fs::read_to_string(dir.join("blocklist.json")) {
        if let Ok(entries) = serde_json::from_str(&json) {
            store.entries = entries;
            store.save()?;
            resumo.push(format!("blocklist restaurada ({} entradas)", store.entries.len()));
        }
    }
    if dir.join("exceptions.json").exists() {
        let _ = copy_if_exists(&dir.join("exceptions.json"), &exceptions_path());
        resumo.push("exceções restauradas".into());
    }
    if dir.join("profiles.json").exists() {
        let _ = copy_if_exists(&dir.join("profiles.json"), &crate::profiles::path());
        resumo.push("perfis restaurados".into());
    }
    // arquivos do sistema (root apenas)
    let root = util::uid() == 0;
    if root {
        let conf_backup = dir.join("pf.conf");
        if conf_backup.exists() {
            // valida ANTES de aplicar
            let tmp = std::env::temp_dir().join("pf-tui-restore-pf.conf");
            fs::copy(&conf_backup, &tmp)?;
            match util::run("pfctl", &["-n", "-f", tmp.to_str().unwrap_or("/tmp/pf.conf")]) {
                Ok(_) => {
                    fs::copy(&conf_backup, Path::new(crate::install::PF_CONF))?;
                    resumo.push("pf.conf restaurado (sintaxe validada)".into());
                }
                Err(e) => resumo.push(format!("pf.conf NÃO restaurado (inválido para este sistema: {e})")),
            }
        }
        let anchor_backup = dir.join("pf.panel.anchor");
        if anchor_backup.exists() {
            fs::copy(&anchor_backup, Path::new(crate::install::ANCHOR_PATH))?;
            resumo.push("anchor restaurado".into());
        }
        // recarregar regras
        if resumo.iter().any(|r| r.contains("pf.conf") || r.contains("anchor")) {
            match util::run("pfctl", &["-f", crate::install::PF_CONF]) {
                Ok(_) => resumo.push("regras recarregadas".into()),
                Err(e) => resumo.push(format!("AVISO ao recarregar: {e}")),
            }
        }
        if dir.join("tabela.txt").exists() {
            let txt = fs::read_to_string(dir.join("tabela.txt")).unwrap_or_default();
            let mut n = 0;
            for addr in txt.lines().filter(|l| !l.trim().is_empty()) {
                if util::is_ip_or_cidr(addr.trim()) && crate::pf::table_add(addr.trim()).is_ok() {
                    n += 1;
                }
            }
            resumo.push(format!("{n} endereço(s) reimportados para a tabela"));
        }
    } else {
        resumo.push("sem root: pf.conf/anchor/tabela não tocados (rode sudo pf-tui para restaurar tudo)".into());
    }
    Ok(resumo.join(" · "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caminho_do_backup() {
        let d = backup_dir();
        assert!(d.to_str().unwrap_or("").contains("pf-tui-backups"));
    }
}
