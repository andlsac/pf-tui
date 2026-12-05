// pf-tui — perfis de blocklist (Casa / Trabalho / Viagem ...)
//
// Um perfil é um "conjunto" nomeado de entradas da blocklist. Aplicar um
// perfil SUBSTITUI a lista atual pelas entradas dele (com confirmação) e
// reaplica tudo na tabela PF. Os perfis ficam em profiles.json, ao lado da
// blocklist, e sobrevivem a reboot.
//
// Uso na aba 2 (Blocklist):
//   'o' abre o gerenciador de perfis:
//     Enter  aplica o perfil selecionado (confirma antes)
//     's'    salva a blocklist atual como um perfil novo (digita o nome)
//     'x'    apaga o perfil selecionado
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::blocklist::Entry;

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Profiles {
    /// Nome do perfil em uso (informativo; a lista "atual" é sempre o arquivo normal)
    #[serde(default)]
    pub active: String,
    #[serde(default)]
    pub map: BTreeMap<String, Vec<Entry>>,
}

pub fn path() -> PathBuf {
    if crate::util::uid() == 0 {
        PathBuf::from(crate::install::STORE_DIR).join("profiles.json")
    } else {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
        PathBuf::from(format!("{home}/.config/pf-panel/profiles.json"))
    }
}

pub fn load() -> Profiles {
    std::fs::read_to_string(path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save(p: &Profiles) -> anyhow::Result<()> {
    if let Some(parent) = path().parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path(), serde_json::to_string_pretty(p)?)?;
    Ok(())
}
