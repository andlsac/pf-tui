// pf-tui — persistência REAL no boot (LaunchDaemon + import sem TUI)
//
// Dois problemas que o macOS não resolve sozinho:
//   1. o estado "PF habilitado" (pfctl -e) NÃO sobrevive ao reboot — o sistema
//      carrega as regras do pf.conf no boot, mas deixa o PF DESATIVADO;
//   2. a tabela <pfpanel_block> começa vazia: o anchor carrega as REGRAS,
//      mas nada importa os endereços salvos em blocklist.json.
//
// Solução: o `--install` grava um LaunchDaemon em
// /Library/LaunchDaemons/br.pftui.boot.plist que roda `pf-tui --boot` como
// root a cada boot. O --boot:
//   1. recarrega pf.conf (regras do anchor);
//   2. ativa o PF (pfctl -e);
//   3. importa blocklist.json inteira para a tabela <pfpanel_block> em LOTE
//      (arquivo temporário + `pfctl -T add -f` — rápido, 1 processo);
//   4. importa exceptions.json para a whitelist <pfpanel_allow>;
//   5. escreve um relatório em /var/log/pf-tui-boot.log.
//
// Assim os bloqueios (FireHOL incluída) estão ativos ANTES de abrir a TUI,
// e o usuário não precisa de script externo nem apertar 'P' após o reboot.
use anyhow::{bail, Result};
use std::io::Write as _;

use crate::install::PF_CONF;
use crate::pf;
use crate::util;

pub const DAEMON_PATH: &str = "/Library/LaunchDaemons/br.pftui.boot.plist";
pub const INSTALL_BIN: &str = "/usr/local/bin/pf-tui";
pub const BOOT_LOG: &str = "/var/log/pf-tui-boot.log";

/// Estado do "ligar o Mac": o que está garantido e o que falta.
#[derive(Clone, Copy, Debug)]
pub struct Persist {
    /// anchor + linha no pf.conf (as regras existem)
    pub anchor: bool,
    /// LaunchDaemon instalado e apontando para um binário que existe
    pub daemon: bool,
}

/// Verificação barata (só leitura de arquivos) — pode rodar sem root.
pub fn persistence_status() -> Persist {
    let anchor = pf::anchor_installed();
    let plist = std::fs::read_to_string(DAEMON_PATH).unwrap_or_default();
    let daemon = !plist.is_empty()
        && std::path::Path::new(INSTALL_BIN).exists()
        && plist.contains(INSTALL_BIN);
    Persist { anchor, daemon }
}

fn plist_content() -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
    <key>Label</key><string>br.pftui.boot</string>\n\
    <key>Comment</key><string>pf-tui: ativa o PF e aplica a blocklist ao ligar o Mac</string>\n\
    <key>ProgramArguments</key>\n\
    <array>\n\
        <string>{INSTALL_BIN}</string>\n\
        <string>--boot</string>\n\
    </array>\n\
    <key>RunAtLoad</key><true/>\n\
    <key>StandardOutPath</key><string>{BOOT_LOG}</string>\n\
    <key>StandardErrorPath</key><string>{BOOT_LOG}</string>\n\
</dict>\n\
</plist>\n"
    )
}

/// Instala o daemon de boot (exige root):
/// 1. copia o binário atual para {INSTALL_BIN} (o daemon precisa de um
///    caminho FIXO — se o usuário apagar target/release, nada para de funcionar);
/// 2. grava o plist em /Library/LaunchDaemons;
/// 3. tenta carregar já (launchctl bootstrap; sem sucesso, segue — vale no boot).
pub fn install_daemon() -> Result<String> {
    if util::uid() != 0 {
        bail!("é preciso rodar como root: sudo pf-tui --install");
    }
    // 1. binário em caminho fixo
    use std::os::unix::fs::PermissionsExt;
    let cur = std::env::current_exe().unwrap_or_else(|_| INSTALL_BIN.into());
    let cur = cur
        .canonicalize()
        .unwrap_or_else(|_| std::path::PathBuf::from(INSTALL_BIN));
    let mut notas: Vec<String> = vec![];
    if cur.to_str() != Some(INSTALL_BIN) {
        std::fs::copy(&cur, INSTALL_BIN)?;
        let mut perm = std::fs::metadata(INSTALL_BIN)?.permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perm.set_mode(0o755);
        std::fs::set_permissions(INSTALL_BIN, perm)?;
        notas.push(format!("binário copiado para {INSTALL_BIN}"));
    }
    // 2. plist
    if let Some(parent) = std::path::Path::new(DAEMON_PATH).parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(DAEMON_PATH, plist_content())?;
    // 3. carregar agora (se conseguir; no boot o launchd carrega sozinho)
    if util::run("launchctl", &["bootstrap", "system", DAEMON_PATH]).is_err() {
        let _ = util::run("launchctl", &["load", DAEMON_PATH]);
    }
    notas.push(format!("daemon de boot instalado em {DAEMON_PATH}"));
    notas.push("no próximo boot: PF ativo + blocklist aplicada automaticamente".into());
    Ok(notas.join("\n"))
}

/// Remove o daemon (mantém anchor e blocklist — o uninstall completo usa isto).
pub fn uninstall_daemon() -> Result<()> {
    let _ = util::run("launchctl", &["bootout", "system/br.pftui.boot"]);
    let _ = util::run("launchctl", &["unload", DAEMON_PATH]);
    if std::path::Path::new(DAEMON_PATH).exists() {
        std::fs::remove_file(DAEMON_PATH)?;
    }
    Ok(())
}

/// Importa endereços em LOTE (rápido): um arquivo temporário com um
/// endereço por linha + um único `pfctl -a <anchor> -t <tabela> -T add -f`.
/// A tabela vai para o ANCHOR (é a tabela que as regras leem — a global
/// não valia nada). Faixas reservadas (LAN/loopback/multicast) NÃO entram
/// na blocklist (derrubariam o roteador/DNS do usuário); na whitelist são
/// legítimas (ex.: o próprio roteador). Devolve quantos foram enviados.
pub fn bulk_import(table: &str, addrs: &[String]) -> Result<usize> {
    if addrs.is_empty() {
        return Ok(0);
    }
    let addrs: Vec<&String> = addrs
        .iter()
        .filter(|a| table != pf::TABLE || !util::is_reserved(a))
        .collect();
    if addrs.is_empty() {
        return Ok(0);
    }
    let tmp = std::env::temp_dir().join(format!("pf-tui-import-{}.txt", std::process::id()));
    {
        let mut f = std::fs::File::create(&tmp)?;
        for a in &addrs {
            writeln!(f, "{a}")?;
        }
    }
    let res = util::run(
        "pfctl",
        &["-a", pf::ANCHOR, "-t", table, "-T", "add", "-f", tmp.to_str().unwrap_or_default()],
    );
    let _ = std::fs::remove_file(&tmp);
    res?;
    Ok(addrs.len())
}

/// Rotina de boot (CLI `--boot`, rodada pelo LaunchDaemon como root).
/// Nunca "falha": tudo é registrado no BOOT_LOG — o boot do usuário não pode
/// quebrar por causa da ferramenta.
pub fn boot_run() -> String {
    let mut log: Vec<String> = vec![format!(
        "== pf-tui --boot {} ==",
        chrono::Local::now().format("%Y-%m-%d %H:%M:%S")
    )];
    let mut ok = true;

    // 1. regras (anchor via pf.conf)
    match util::run("pfctl", &["-f", PF_CONF]) {
        Ok(_) => log.push("[ok] regras carregadas (pfctl -f /etc/pf.conf)".into()),
        Err(e) => {
            ok = false;
            log.push(format!("[aviso] pfctl -f: {e}"));
        }
    }
    // 1b. a verdade sobre o bloqueio: as regras só valem se o pf.conf CHAMA
    // o anchor (`anchor "pf.panel"`). Sem isso, tudo abaixo é inócuo.
    if pf::anchor_installed() {
        log.push("[ok] anchor pf.panel ativo (chamado nas regras)".into());
    } else {
        ok = false;
        log.push(
            "[aviso] pf.conf NÃO chama `anchor \"pf.panel\"` — bloqueio sem efeito; rode `sudo pf-tui --install`"
                .into(),
        );
    }
    // 2. ativar o PF ("already enabled" não é erro)
    match util::run("pfctl", &["-e"]) {
        Ok(m) => log.push(format!("[ok] PF ativado ({})", m.trim())),
        Err(e) => {
            let s = e.to_string();
            if s.contains("already") || s.contains("Enabled") {
                log.push("[ok] PF já estava ativo".into());
            } else {
                ok = false;
                log.push(format!("[aviso] pfctl -e: {s}"));
            }
        }
    }
    // 3. blocklist inteira -> tabela (em lote)
    let store = crate::blocklist::Store::load(None); // root: /etc/pf.panel/blocklist.json
    let addrs: Vec<String> = {
        let mut v: Vec<String> = store.entries.iter().map(|e| e.addr.clone()).collect();
        v.sort();
        v.dedup();
        v
    };
    match bulk_import(pf::TABLE, &addrs) {
        Ok(n) if n > 0 => {
            let ignorados = store.entries.len() - n;
            if ignorados > 0 {
                log.push(format!(
                    "[ok] {n} endereço(s) importados para <{}> do anchor (de {} entradas; {} faixa(s) reservada(s) ignorada(s))",
                    pf::TABLE,
                    store.entries.len(),
                    ignorados
                ));
            } else {
                log.push(format!(
                    "[ok] {n} endereço(s) importados para <{}> do anchor",
                    pf::TABLE
                ));
            }
        }
        Ok(_) => log.push("[ok] blocklist vazia — nada a importar".into()),
        Err(e) => {
            ok = false;
            log.push(format!("[aviso] importação da blocklist: {e}"));
        }
    }
    // 4. whitelist -> <pfpanel_allow>
    let exc: Vec<String> = std::fs::read_to_string(crate::backup::exceptions_path())
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
        .unwrap_or_default();
    match bulk_import(pf::ALLOW, &exc) {
        Ok(n) if n > 0 => log.push(format!("[ok] {n} exceção(ões) na whitelist <{}>", pf::ALLOW)),
        Ok(_) => log.push("[ok] whitelist vazia".into()),
        Err(e) => {
            ok = false;
            log.push(format!("[aviso] importação da whitelist: {e}"));
        }
    }
    if !ok {
        log.push("(rode `sudo pf-tui --install` se algo acima persistir em falhar)".into());
    }
    log.push(String::new());

    // relatório (append) — sem log em caso de falha de escrita
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(BOOT_LOG) {
        for l in &log {
            writeln!(f, "{l}").ok();
        }
    }
    log.join("\n")
}
