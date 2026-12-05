// pf-tui — histórico persistente de conexões observadas (JSONL) + exportação CSV
//
// Tudo que a aba Apps vê é gravado em history.jsonl (uma linha JSON por
// conexão observada, com deduplicação por sessão via known.json). Isso permite
// responder "quem esse app acessou" mesmo DEPOIS que a conexão fecha e some
// do lsof. 'E' na aba Logs exporta tudo para CSV.
//
// Opcional (item "alerta de primeira conexão"): quando um app conecta a um
// IP que NUNCA foi visto antes, o pf-tui mostra um aviso na tela e, se a
// notificação estiver ligada ('n' no Dashboard), também envia uma notificação
// do macOS (osascript).
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::io::Write as _;
use std::path::PathBuf;

/// Linha do histórico (uma conexão observada).
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct HistRow {
    /// "2026-12-04 14:03:22"
    pub ts: String,
    pub app: String,
    pub pid: String,
    pub ip: String,
    pub port: u16,
    pub state: String,
    pub country: String,
    /// true se foi a primeira vez que vimos app+ip nesta instalação
    pub first: bool,
}

/// Configuração mínima (notificações ligadas/desligadas).
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Config {
    pub notify: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config { notify: false }
    }
}

pub struct History {
    pub rows: Vec<HistRow>,
    known: HashSet<String>,
    path: PathBuf,
    known_path: PathBuf,
    /// em memória, apenas desta sessão
    session_keys: HashSet<String>,
}

fn base_dir() -> PathBuf {
    if crate::util::uid() == 0 {
        PathBuf::from(crate::install::STORE_DIR)
    } else {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
        PathBuf::from(format!("{home}/.config/pf-panel"))
    }
}

const MAX_ROWS: usize = 5000;

impl History {
    pub fn load() -> History {
        let dir = base_dir();
        let path = dir.join("history.jsonl");
        let known_path = dir.join("known.json");
        std::fs::create_dir_all(&dir).ok();
        let known: HashSet<String> = std::fs::read_to_string(&known_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        // lê apenas as últimas MAX_ROWS linhas
        let mut rows: Vec<HistRow> = vec![];
        if let Ok(s) = std::fs::read_to_string(&path) {
            let lines: Vec<&str> = s.lines().collect();
            let start = lines.len().saturating_sub(MAX_ROWS);
            for l in &lines[start..] {
                if let Ok(r) = serde_json::from_str::<HistRow>(l) {
                    rows.push(r);
                }
            }
        }
        History {
            rows,
            known,
            path,
            known_path,
            session_keys: HashSet::new(),
        }
    }

    pub fn load_config() -> Config {
        let dir = base_dir();
        std::fs::read_to_string(dir.join("config.json"))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save_config(cfg: &Config) -> anyhow::Result<()> {
        let dir = base_dir();
        std::fs::create_dir_all(&dir)?;
        std::fs::write(dir.join("config.json"), serde_json::to_string_pretty(cfg)?)?;
        Ok(())
    }

    fn ts_now() -> String {
        chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
    }

    /// Grava conexões observadas agora. Devolve mensagens de "primeira conexão"
    /// para exibir como alerta (no máximo 3 para não virar spam).
    pub fn record(&mut self, conns: &[(String, String, String, u16, String)], country: &dyn Fn(&str) -> String) -> Vec<String> {
        let mut alerts: Vec<String> = vec![];
        let mut new_rows: Vec<HistRow> = vec![];
        for (app, pid, ip, port, state) in conns {
            let key = format!("{app}|{ip}|{port}");
            if self.session_keys.contains(&key) {
                continue; // já gravamos nesta sessão — não duplique
            }
            self.session_keys.insert(key.clone());
            let global_key = format!("{app}|{ip}");
            let first = !self.known.contains(&global_key);
            self.known.insert(global_key);
            if first {
                let cc = country(ip);
                let ccs = if cc.is_empty() { String::new() } else { format!(" ({cc})") };
                alerts.push(format!("{app} → {ip}:{port}{ccs}"));
            }
            new_rows.push(HistRow {
                ts: Self::ts_now(),
                app: app.clone(),
                pid: pid.clone(),
                ip: ip.clone(),
                port: *port,
                state: state.clone(),
                country: country(ip),
                first,
            });
        }
        if !new_rows.is_empty() {
            self.append(&new_rows);
            self.rows.extend(new_rows);
            if self.rows.len() > MAX_ROWS {
                self.rows.drain(0..self.rows.len() - MAX_ROWS);
            }
            self.save_known();
        }
        alerts.truncate(3);
        alerts
    }

    /// Anexa apenas as linhas novas ao arquivo (append atômico por linha).
    fn append(&self, rows: &[HistRow]) {
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&self.path) {
            for r in rows {
                let _ = writeln!(f, "{}", serde_json::to_string(r).unwrap_or_default());
            }
        }
    }

    fn save_known(&self) {
        if let Ok(s) = serde_json::to_string(&self.known) {
            std::fs::write(&self.known_path, s).ok();
        }
    }

    /// Exporta TODO o histórico para CSV; devolve o caminho criado.
    pub fn export_csv(&self) -> anyhow::Result<String> {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
        let ts = chrono::Local::now().format("%Y%m%d-%H%M%S");
        let out = PathBuf::from(format!("{home}/pf-tui-historico-{ts}.csv"));
        let mut w = std::io::BufWriter::new(std::fs::File::create(&out)?);
        writeln!(w, "quando,app,pid,ip,porta,estado,pais,primeira_vez")?;
        for r in &self.rows {
            writeln!(
                w,
                "{},{},{},{},{},{},{},{}",
                r.ts,
                csv_safe(&r.app),
                r.pid,
                r.ip,
                r.port,
                r.state,
                r.country,
                if r.first { "sim" } else { "nao" }
            )?;
        }
        w.flush()?;
        Ok(out.display().to_string())
    }
}

fn csv_safe(s: &str) -> String {
    if s.contains(',') || s.contains('"') {
        format!("\"{}\"", s.replace('"', "'"))
    } else {
        s.to_string()
    }
}

/// Envia notificação do macOS (best-effort, em thread separada para não travar).
pub fn notify_mac(title: &str, body: &str) {
    let t = title.to_string();
    let b = body.to_string();
    std::thread::spawn(move || {
        let _ = std::process::Command::new("osascript")
            .arg("-e")
            .arg(format!("display notification \"{}\" with title \"{}\"", b.replace('"', "'"), t))
            .output();
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_escapa_virgula() {
        assert_eq!(csv_safe("chrome"), "chrome");
        assert_eq!(csv_safe("a,b"), "\"a,b\"");
    }
}
