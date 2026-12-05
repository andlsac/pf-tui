// pf-tui — integração (somente leitura) com o LuLu
use std::path::Path;

pub struct LuluInfo {
    pub installed: bool,
    pub files: Vec<(String, String)>, // (caminho, tamanho)
}

/// Detecta o LuLu e lista os arquivos de regras/estado dele.
/// O LuLu não tem CLI oficial: o gerenciamento de regras de APP continua no app;
/// aqui lemos o diretório de suporte dele para dar visibilidade.
pub fn scan() -> LuluInfo {
    let installed = Path::new("/Applications/LuLu.app").exists();
    let mut files = vec![];
    let base = Path::new("/Library/Application Support/LuLu");
    if let Ok(rd) = std::fs::read_dir(base) {
        for e in rd.flatten() {
            let p = e.path();
            let is_plist = p.extension().map(|x| x == "plist").unwrap_or(false);
            if is_plist || p.is_file() {
                let size = e.metadata().map(|m| m.len()).unwrap_or(0);
                files.push((p.display().to_string(), human_size(size)));
            }
        }
        files.sort();
    }
    LuluInfo { installed, files }
}

fn human_size(b: u64) -> String {
    if b >= 1_048_576 {
        format!("{:.1} MB", b as f64 / 1_048_576.0)
    } else if b >= 1024 {
        format!("{:.1} KB", b as f64 / 1024.0)
    } else {
        format!("{b} B")
    }
}
