// pf-tui — TUI para administrar o PF do macOS
mod app;
mod apps;
mod backup;
mod blocklist;
mod boot;
mod geo;
mod history;
mod install;
mod logs;
mod map;
mod lookup;
mod lulu;
mod pf;
mod profiles;
mod ui;
mod util;
mod whois;

use anyhow::Result;
use std::io;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut store: Option<String> = None;
    let mut do_install = false;
    let mut do_uninstall = false;
    let mut yes = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_help();
                return;
            }
            "-V" | "--version" => {
                println!("pf-tui {VERSION}");
                return;
            }
            "--install" => do_install = true,
            "--uninstall" => do_uninstall = true,
            "--boot" => {
                // rodado pelo LaunchDaemon no boot (como root): ativa o PF e
                // importa a blocklist/whitelist SEM abrir a interface
                print!("{}", boot::boot_run());
                return;
            }
            "-y" | "--yes" => yes = true,
            "--store" => {
                i += 1;
                match args.get(i) {
                    Some(p) => store = Some(p.clone()),
                    None => {
                        eprintln!("--store requer um caminho");
                        std::process::exit(2);
                    }
                }
            }
            other => {
                eprintln!("argumento desconhecido: {other}\n");
                print_help();
                std::process::exit(2);
            }
        }
        i += 1;
    }

    if do_install || do_uninstall {
        if let Err(e) = install::run(do_install, do_uninstall, yes) {
            eprintln!("erro: {e}");
            std::process::exit(1);
        }
        return;
    }

    if let Err(e) = run_tui(store.as_deref()) {
        eprintln!("erro: {e}");
        std::process::exit(1);
    }
}

fn run_tui(store: Option<&str>) -> Result<()> {
    crossterm::terminal::enable_raw_mode()?;
    let mut stdout = io::stdout();
    crossterm::execute!(stdout, crossterm::terminal::EnterAlternateScreen)?;
    let backend = ratatui::backend::CrosstermBackend::new(stdout);
    let mut terminal = ratatui::Terminal::new(backend)?;
    let res = app::run_app(&mut terminal, store);
    crossterm::terminal::disable_raw_mode()?;
    crossterm::execute!(terminal.backend_mut(), crossterm::terminal::LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    res
}

fn print_help() {
    println!(
        "pf-tui {VERSION} — interface TUI para administrar o PF do macOS

USO
  sudo pf-tui                    abre a interface (pfctl precisa de root)
  sudo pf-tui --install [--yes]  instala o anchor /etc/pf.anchors/pf.panel + pf.conf + daemon de boot (persistente)
  sudo pf-tui --uninstall        desfaz a instalação (mantém a blocklist)
  pf-tui --boot                  modo silencioso do boot: ativa o PF e importa a blocklist (sem TUI)
  pf-tui --store <caminho>       usa um arquivo de blocklist alternativo (modo demo/sem root)

ABAS
  1 Dashboard · 2 Blocklist · 3 Apps · 4 DNS · 5 Logs · 6 Regras · 7 LuLu  (Tab navega)

TABELA
  Os bloqueios ficam na tabela <pfpanel_block> com regras
  `block drop quick` de entrada e saída dentro do anchor pf.panel.
  IPs na tabela <pfpanel_allow> NUNCA são bloqueados (whitelist, tecla W).

EXTRAS
  mapa de conexões: 'M' na aba 3 abre uma árvore App › domínio › IP com barras
  de atividade e toggles de permitir/bloquear (estilo Little Snitch)
  boot automático: o --install instala um daemon que, ao ligar o Mac, ativa o
  PF e aplica a blocklist inteira (FireHOL incluída) — nada de apertar 'P'
  aba 5 Logs: bloqueios reais do PF (pflog) + histórico de conexões por app
  'S'/'R' no Dashboard: snapshot/restore da configuração inteira
  'I' no Dashboard: (re)instalar o daemon de persistência no boot
  'o' na Blocklist: perfis (Casa/Trabalho/Viagem)
  'U' na Blocklist: atualizar com blocklist pública (preview antes de aplicar)
  'L' na aba DNS: teste de vazamento DNS
"
    );
}
