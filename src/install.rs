// pf-tui — instalação/remoção do anchor PF persistente
use anyhow::{bail, Result};
use std::fs;
use std::io::Write;
use std::path::Path;

use crate::{blocklist::Store, boot, pf, util};

pub const ANCHOR_PATH: &str = "/etc/pf.anchors/pf.panel";
pub const PF_CONF: &str = "/etc/pf.conf";
pub const STORE_DIR: &str = "/etc/pf.panel";
const BACKUP: &str = "/etc/pf.conf.pf-tui.bak";
const ANCHOR_LINE: &str = "load anchor \"pf.panel\" from \"/etc/pf.anchors/pf.panel\"";
/// A CHAMADA do anchor. Sem esta linha o `load anchor` carrega o arquivo
/// (a tabela existe, o `pfctl -s rules` não mostra erro) mas NENHUM PACOTE
/// é avaliado pelas regras — era o bug do "bloqueio ativo na tela, zero
/// efeito na rede".
const ANCHOR_CALL: &str = "anchor \"pf.panel\"";

// NOTA 1: na gramática do pf.conf a direção (in/out) vem ANTES de `log`.
// `block drop log out quick` é inválido; o correto é `block drop out log quick`.
// NOTA 2: a tabela <pfpanel_allow> é a WHITELIST: regras `pass quick` para ela
// vêm ANTES dos `block quick`, então um IP na allow NUNCA é bloqueado.
const ANCHOR_CONTENT: &str = "\
# pf-tui - tabela e regras de bloqueio (gerado automaticamente; nao edite)
table <pfpanel_block> persist
table <pfpanel_allow> persist

# WHITELIST — vence os block abaixo (regras pass antes dos block, com quick)
pass out log quick to <pfpanel_allow>
pass in log quick from <pfpanel_allow>

# Bloqueia saida para os IPs da tabela
block drop out log quick from any to <pfpanel_block>

# Bloqueia entrada vinda dos IPs da tabela
block drop in log quick from <pfpanel_block> to any
";

pub fn run(do_install: bool, do_uninstall: bool, yes: bool) -> Result<()> {
    let _ = do_install; // do_install implícito: sem flags = instalar
    if do_uninstall {
        uninstall()
    } else {
        install(yes)
    }
}

fn confirm(yes: bool, plan: &str) -> Result<bool> {
    if yes {
        return Ok(true);
    }
    println!("{plan}");
    print!("\nAplicar? [s/N] ");
    std::io::stdout().flush().ok();
    let mut ans = String::new();
    std::io::stdin().read_line(&mut ans).unwrap_or(0);
    let a = ans.trim().to_lowercase();
    Ok(a == "s" || a == "y" || a == "sim" || a == "yes")
}

fn install(yes: bool) -> Result<()> {
    if util::uid() != 0 {
        bail!("é preciso rodar como root: sudo pf-tui --install");
    }
    let plan = format!(
        "\n== Instalação do pf-tui ==\n \
         1. criar {ANCHOR_PATH} com a tabela <pfpanel_block> e regras `block drop quick`\n \
         2. backup de {PF_CONF} em {BACKUP} (se não existir)\n \
         3. inserir `{ANCHOR_LINE}` E `anchor \"pf.panel\"` no pf.conf (validado com pfctl -n antes de salvar)\n \
         4. recarregar regras (pfctl -f /etc/pf.conf) e ativar o PF (pfctl -e)\n \
         5. importar os endereços salvos em {STORE_DIR}/blocklist.json para a tabela do anchor\n \
         6. instalar o daemon de boot (LaunchDaemon): ao ligar o Mac o PF\n \
            é ativado e a blocklist é aplicada automaticamente, sem TUI\n"
    );
    if !confirm(yes, &plan)? {
        println!("abortado.");
        return Ok(());
    }

    // 1. anchor
    fs::create_dir_all("/etc/pf.anchors")?;
    fs::write(ANCHOR_PATH, ANCHOR_CONTENT)?;
    println!("[ok] anchor escrito em {ANCHOR_PATH}");

    // 1b. valida o anchor com o pfctl deste sistema ANTES de mexer no pf.conf
    if let Err(e) = util::run("pfctl", &["-n", "-f", ANCHOR_PATH]) {
        bail!(
            "o anchor gerado foi rejeitado pelo pfctl deste sistema:\n{e}\n\nNada mais foi alterado (pf.conf intocado). Corrija manualmente {} ou reporte o erro.",
            ANCHOR_PATH
        );
    }
    println!("[ok] sintaxe do anchor validada (pfctl -n -f)");

    // 2/5. blocklist persistente
    fs::create_dir_all(STORE_DIR)?;
    let store = Store::load(None);
    if !Path::new(&store.path).exists() {
        store.save()?;
        println!("[ok] blocklist inicial em {}", store.path.display());
    }

    // 3. pf.conf: insere o `load anchor` E a chamada `anchor "pf.panel"`
    // (uma sem a outra = regras carregadas mas nunca avaliadas). Valida a
    // config nova com `pfctl -n -f` ANTES de sobrescrever o pf.conf.
    let conf = fs::read_to_string(PF_CONF)?;
    let has = |wanted: &str| conf.lines().any(|l| l.trim() == wanted);
    if has(ANCHOR_LINE) && has(ANCHOR_CALL) {
        println!("[ok] {PF_CONF} já carrega e chama pf.panel");
    } else {
        if !Path::new(BACKUP).exists() {
            fs::copy(PF_CONF, BACKUP)?;
            println!("[ok] backup salvo em {BACKUP}");
        }
        let block = format!("{ANCHOR_LINE}\n{ANCHOR_CALL}\n");
        let mut out = String::new();
        let mut inserted = false;
        for line in conf.lines() {
            let l = line.trim();
            if l == ANCHOR_LINE || l == ANCHOR_CALL {
                continue; // remove duplicatas antigas; reinserimos juntas
            }
            if !inserted && l.starts_with("anchor") {
                out.push_str(&block);
                inserted = true;
            }
            out.push_str(line);
            out.push('\n');
        }
        if !inserted {
            out.push_str(&block);
        }
        let tmp = std::env::temp_dir().join(format!("pf-tui-conf-{}", std::process::id()));
        fs::write(&tmp, &out)?;
        if let Err(e) = util::run("pfctl", &["-n", "-f", tmp.to_str().unwrap_or_default()]) {
            let _ = fs::remove_file(&tmp);
            bail!(
                "pf.conf novo foi rejeitado pelo pfctl (nada foi alterado):\n{e}\n\nConfira {PF_CONF} e tente de novo."
            );
        }
        fs::write(PF_CONF, out)?;
        let _ = fs::remove_file(&tmp);
        println!("[ok] pf.conf: load anchor + `anchor \"pf.panel\"` inseridos (sintaxe validada)");
    }

    // 4. recarregar + ativar
    // Nota: o macOS sempre imprime "Use of -f option, could result in flushing of
    // rules..." — é apenas um aviso, não um erro (exit 0 quando a sintaxe é válida).
    match util::run("pfctl", &["-f", PF_CONF]) {
        Ok(_) => println!("[ok] regras recarregadas (pfctl -f /etc/pf.conf)"),
        Err(e) => bail!("falha ao carregar regras (pfctl -f): {e}"),
    }
    match util::run("pfctl", &["-e"]) {
        Ok(o) => println!("[ok] pfctl -e: {o}"),
        Err(e) => println!("[aviso] não consegui ativar o PF (pode já estar ativo): {e}"),
    }

    // 5. importar endereços salvos + confirmar estado final
    let mut n = 0;
    for e in &store.entries {
        if pf::table_add(&e.addr).is_ok() {
            n += 1;
        }
    }
    let pulados = store.entries.len() - n;
    if pulados > 0 {
        println!("[info] {pulados} endereço(s) ignorado(s) — faixas reservadas (LAN) nunca são bloqueadas");
    }
    println!("[ok] {n} endereço(s) importado(s) para <{}> do anchor {}", pf::TABLE, pf::ANCHOR);
    match util::run("pfctl", &["-s", "info"]) {
        Ok(info) => {
            let primeira = info.lines().next().unwrap_or("");
            println!("[ok] estado do PF: {primeira}");
        }
        Err(_) => {}
    }
    // 6. daemon de boot: PF ativo + blocklist aplicada automaticamente ao ligar
    match boot::install_daemon() {
        Ok(m) => {
            println!("[ok] daemon de boot instalado");
            println!("     {}", m.replace('\n', "\n     "));
        }
        Err(e) => println!("[aviso] daemon de boot não instalado: {e}"),
    }
    println!("\nPronto. Rode `sudo pf-tui` para abrir a interface.");
    Ok(())
}

fn uninstall() -> Result<()> {
    if util::uid() != 0 {
        bail!("é preciso rodar como root: sudo pf-tui --uninstall");
    }
    if Path::new(ANCHOR_PATH).exists() {
        fs::remove_file(ANCHOR_PATH)?;
        println!("[ok] {ANCHOR_PATH} removido");
    }
    let conf = fs::read_to_string(PF_CONF).unwrap_or_default();
    if conf.contains("pf.panel") {
        if !Path::new(BACKUP).exists() {
            fs::copy(PF_CONF, BACKUP)?;
        }
        let out = conf
            .lines()
            .filter(|l| !l.contains("pf.panel"))
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        fs::write(PF_CONF, out)?;
        println!("[ok] linha do anchor removida de {PF_CONF}");
    }
    match util::run("pfctl", &["-f", PF_CONF]) {
        Ok(_) => println!("[ok] regras recarregadas sem o anchor"),
        Err(e) => println!("[aviso] pfctl -f: {e}"),
    }
    match boot::uninstall_daemon() {
        Ok(_) => println!("[ok] daemon de boot removido ({} não roda mais no boot)", boot::INSTALL_BIN),
        Err(e) => println!("[aviso] daemon de boot: {e}"),
    }
    println!("[ok] blocklist mantida em {STORE_DIR}/blocklist.json (remova manualmente se quiser)");
    Ok(())
}

/// Migração automática para o anchor v2 (com a whitelist <pfpanel_allow>).
/// Chamada no início da TUI: se o anchor antigo está instalado e rodamos como
/// root, atualiza o arquivo (com validação pfctl ANTES de recarregar).
/// Devolve mensagem para a UI exibir quando houver algo a reportar.
pub fn migrate_anchor() -> Option<String> {
    if util::uid() != 0 {
        return Some(
            "exceções ('W') precisam do anchor v2: rode `sudo pf-tui --install` para atualizar".into(),
        );
    }
    let old = match fs::read_to_string(ANCHOR_PATH) {
        Ok(s) => s,
        Err(_) => return None, // sem anchor: nada a migrar (o install cuida)
    };
    if old.contains("pfpanel_allow") {
        return None; // já está no v2
    }
    fs::write(ANCHOR_PATH, ANCHOR_CONTENT).ok()?;
    if let Err(e) = util::run("pfctl", &["-n", "-f", ANCHOR_PATH]) {
        return Some(format!("falha ao validar o anchor atualizado ({e}) — rode `sudo pf-tui --install`"));
    }
    match util::run("pfctl", &["-f", PF_CONF]) {
        Ok(_) => Some("anchor atualizado para v2 (whitelist 'W' disponível)".into()),
        Err(e) => Some(format!("anchor v2 escrito, mas falhou recarregar: {e}")),
    }
}
