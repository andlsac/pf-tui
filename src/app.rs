// pf-tui — estado da aplicação, entrada de teclado e ações
use anyhow::Result;
use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::{
    apps::{self, AppRow},
    backup,
    blocklist::{Entry, Store},
    boot, geo, history, install, logs, lulu, map, lookup, pf, profiles, ui, util, whois,
};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Fonte pública de blocklist (firehol_level1: IPs maliciosos conhecidos —
/// scanners, botnets, abusers. Veja https://github.com/firehol/blocklist-ipsets)
const BLOCKLIST_URL: &str =
    "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset";

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Tab {
    Dashboard,
    Blocklist,
    Apps,
    Dns,
    Logs,
    Rules,
    Lulu,
}

impl Tab {
    pub const ALL: [Tab; 7] = [
        Tab::Dashboard,
        Tab::Blocklist,
        Tab::Apps,
        Tab::Dns,
        Tab::Logs,
        Tab::Rules,
        Tab::Lulu,
    ];

    pub fn title(&self) -> &'static str {
        match self {
            Tab::Dashboard => "1 Dashboard",
            Tab::Blocklist => "2 Blocklist",
            Tab::Apps => "3 Apps",
            Tab::Dns => "4 DNS",
            Tab::Logs => "5 Logs",
            Tab::Rules => "6 Regras",
            Tab::Lulu => "7 LuLu",
        }
    }

    /// Descrição curta exibida na barra abaixo das abas.
    pub fn desc(&self) -> &'static str {
        match self {
            Tab::Dashboard => "visão geral + gráficos — 'm' logs agora · 'v' velocidade · 'S' snapshot · 'R' restaurar · 'n' notificações",
            Tab::Blocklist => "o que está bloqueado — 'a' adiciona · 'u' desbloqueia · 'o' perfis · 'U' atualizar de fonte pública · 'x' exceções",
            Tab::Apps => "monitor por app — 'M' mapa de conexões · 'p' PAUSA o ao vivo (selecionar com calma) · 'b' bloqueia IP · 'd'/Enter painel do IP: digite bloquear · desbloquear · remover · exceção · 'k' derruba conexões ativas · 'w' laudo whois · 'W' bloqueia o app MENOS o IP selecionado",
            Tab::Dns => "pesquisa domínio→IP e IP→nome — Enter resolve · 'w' laudo whois completo · 'b' bloqueia · 'L' teste de vazamento DNS",
            Tab::Logs => "o PF BATEU em alguém? bloqueios reais (pflog) + histórico de apps · 'E' exporta CSV",
            Tab::Rules => "regras ativas do PF (pfctl -sr) — somente leitura",
            Tab::Lulu => "integração com o LuLu (leitura) — o LuLu bloqueia apps, o pf-tui bloqueia IPs",
        }
    }
}

pub enum Popup {
    /// Campo de texto; o segundo item diz para que serve o input
    Add(String, InputKind),
    /// Confirmação de ação destrutiva
    Confirm(ConfirmAction),
    /// Mensagem informativa/erro
    Msg(String),
    /// Painel de detalhes de um IP com DIALOG DE COMANDO embutido
    /// ('d'/Enter): o texto informativo + ip/app alvo + o comando digitado.
    /// Digitar "bloquear/desbloquear/remover/exceção" e Enter executa.
    IpInfo {
        text: String,
        ip: String,
        app: String,
        cmd: String,
    },
    /// Help completo (rolável)
    Help,
    /// Glossário da aba atual (rolável)
    Glossary,
    /// Gerenciador de perfis (j/k · Enter aplica · s salva · x apaga)
    Profiles,
    /// Lista de exceções da whitelist (j/k · x remove)
    Exceptions,
}

/// Comandos do diálogo do painel de IP ('d'). Acento é opcional: digitar
/// "excecao" é o mesmo que "exceção". O que cada um faz:
///   bloquear    → salva na blocklist E aplica à tabela do PF (igual 'b')
///   desbloquear → tira SÓ da tabela (continua salvo; 'P' reaplica)
///   remover     → tira da blocklist E desbloqueia (sobra nada)
///   exceção     → whitelist: nunca mais bloqueado (tira das outras listas)
pub const COMANDOS_IP: [(&str, &str); 4] = [
    ("bloquear", "bloquear"),
    ("desbloquear", "desbloquear"),
    ("remover", "remover"),
    ("excecao", "exceção"),
];

/// Minúsculas sem acento (ç→c, ã→a, ...) para casar "exceção" == "excecao".
fn deaccent(s: &str) -> String {
    s.to_lowercase()
        .chars()
        .map(|c| match c {
            'á' | 'à' | 'â' | 'ã' | 'ä' => 'a',
            'é' | 'è' | 'ê' | 'ë' => 'e',
            'í' | 'ì' | 'î' | 'ï' => 'i',
            'ó' | 'ò' | 'ô' | 'õ' | 'ö' => 'o',
            'ú' | 'ù' | 'û' | 'ü' => 'u',
            'ç' => 'c',
            _ => c,
        })
        .collect()
}

/// Casa o texto digitado com um comando (por prefixo, sem acento).
/// Some("bloquear") para "b", "blo" ou "bloquear". None se ambíguo
/// ou se nada começa assim.
pub fn match_command(input: &str) -> Option<&'static str> {
    let i = deaccent(input.trim());
    if i.is_empty() {
        return None;
    }
    let hits: Vec<&'static str> = COMANDOS_IP
        .iter()
        .filter(|(k, _)| k.starts_with(&i))
        .map(|(_, v)| *v)
        .collect();
    if hits.len() == 1 {
        Some(hits[0])
    } else {
        None
    }
}

/// Dica ao vivo para a barra de comando do painel: o que Enter vai executar.
pub fn command_hint(input: &str) -> String {
    let i = deaccent(input.trim());
    if i.is_empty() {
        return String::new();
    }
    let hits: Vec<&str> = COMANDOS_IP.iter().filter(|(k, _)| k.starts_with(&i)).map(|(k, _)| *k).collect();
    match hits.len() {
        0 => "✗ não conheço esse comando".into(),
        1 => format!("→ {}", COMANDOS_IP.iter().find(|(k, _)| *k == hits[0]).map(|(_, v)| *v).unwrap_or(hits[0])),
        _ => "? ambíguo — continue digitando".into(),
    }
}

#[derive(Clone, Copy, PartialEq)]
pub enum InputKind {
    /// adicionar IP/CIDR/domínio à blocklist
    BlockAddr,
    /// nome de um perfil novo
    ProfileName,
}

#[derive(Clone)]
pub enum ConfirmAction {
    DeleteEntry(String),  // remove do arquivo E da tabela
    UnpushEntry(String),  // tira apenas da tabela PF
    TogglePf(bool),       // liga/desliga PF
    FlushTable,           // esvazia a tabela
    RefreshDomains,       // re-resolve domínios salvos
    KillState(String, String), // (ip, app) — pfctl -k
    BlockAppExcept(Vec<String>, String, String), // (ips a bloquear, ip de exceção, app)
    ApplyProfile(String), // aplica perfil
    DeleteProfile(String),
    ApplyUpdate(String, Vec<String>), // (fonte, ips novos) — blocklist pública
    RestoreSnapshot(String),          // caminho do snapshot
    InstallDaemon,                    // persistência no boot (LaunchDaemon + --boot)
}

/// Uma linha da aba Apps: conexão remota de um processo.
#[derive(Clone)]
pub struct FlatConn {
    pub app: String,
    pub pid: String,
    pub remote: String,
    pub local: String,
    pub state: String,
}

/// Situação de um IP de destino nas decisões do usuário (blocklist/whitelist
/// do PF). Tem prioridade sobre a heurística de porta na coluna Avaliação:
/// depois de apertar 'b', a linha da conexão para de dizer "normal" e passa
/// a dizer a verdade — "bloqueado".
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum IpState {
    /// na whitelist <pfpanel_allow> — nunca bloqueado
    Exception,
    /// valendo AGORA na tabela <pfpanel_block>: conexões novas caem
    Blocked,
    /// salvo na blocklist, mas ainda não aplicado (ex.: TUI sem root)
    Pending,
    /// nenhuma decisão
    Neutral,
}

impl IpState {
    pub fn label(&self) -> &'static str {
        match self {
            IpState::Exception => "exceção",
            IpState::Blocked => "bloqueado",
            IpState::Pending => "pendente",
            IpState::Neutral => "",
        }
    }
}

pub struct App {
    pub tab: Tab,
    pub should_quit: bool,
    pub popup: Option<Popup>,
    pub popup_scroll: usize,
    pub filtering: bool,
    pub filter: String,
    pub selected: usize,
    pub scroll: usize,

    pub store: Store,
    pub pf: pf::PfInfo,
    pub members: HashSet<String>,
    pub anchor_installed: bool,
    /// Persistência no boot: anchor + daemon de boot (LaunchDaemon)
    pub persist: boot::Persist,
    pub states: Vec<String>,
    pub rules_text: Vec<String>,

    pub apps: Vec<AppRow>,
    pub apps_err: Option<String>,
    pub apps_last: Instant,
    /// 'p' na aba Apps: congela o "ao vivo" (lista e mapa param de se mexer
    /// — selecionar uma linha pra bloquear fica possível) — 'p' de novo retoma
    pub apps_paused: bool,

    /// Mapa de conexões ('M' na aba Apps): árvore App › domínio › IP, estilo LS.
    /// A árvore vem FECHADA (cada app é uma linha-resumo); Enter abre o app.
    pub apps_map: bool,
    pub map_rows: Vec<map::MapRow>,
    pub map_sel: usize,
    /// apps abertos (Enter alterna; a árvore inicia toda fechada)
    pub map_expanded: HashSet<String>,
    /// domínios fechados dentro de um app aberto
    pub map_dom_collapsed: HashSet<String>,
    /// busca no mapa ('/'): filtra por app, IP, domínio, país ou serviço
    pub map_search: String,
    pub map_filtering: bool,
    /// total de linhas da árvore antes do filtro (mostra "n de m")
    pub map_total: usize,

    /// Nome reverso (PTR) por IP: Some(nome) ou None (consultado, sem PTR)
    pub ptrs: HashMap<String, Option<String>>,
    pub ptr_pending: HashSet<String>,
    pub ptr_tx: std::sync::mpsc::Sender<(String, Option<String>)>,
    pub ptr_rx: Receiver<(String, Option<String>)>,
    /// Consulta de detalhe via 'd': (app, destino, ip, canal)
    pub ptr_detail: Option<(String, String, String, Receiver<Result<Vec<String>, String>>)>,

    /// Geolocalização offline (carregada se os CSVs existirem; veja update-geoip.sh)
    pub geo: Option<Arc<geo::GeoDb>>,

    /// Whitelist/exceções: IPs que NUNCA são bloqueados (tabela <pfpanel_allow>)
    pub exceptions: Vec<String>,

    /// Histórico persistente + alertas de primeira conexão
    pub hist: history::History,
    pub notify: history::Config,

    /// Perfis
    pub profiles: profiles::Profiles,

    /// Log do PF (pflog): linhas parseadas + stream ao vivo
    pub logs: Vec<logs::LogRow>,
    pub logs_rx: Option<Receiver<logs::LogRow>>,
    pub logs_err: Option<String>,
    pub logs_last: Instant,

    /// Download de blocklist pública em andamento
    pub update_job: Option<Receiver<Result<(String, Vec<String>), String>>>,

    /// Laudo whois ('w'): (alvo consultado, canal do resultado)
    pub intel_job: Option<(String, Receiver<Result<Vec<String>, String>>)>,

    pub lulu_app: bool,
    pub lulu_files: Vec<(String, String)>,

    pub dns_input: String,
    pub dns_results: Vec<String>,
    pub dns_busy: bool,
    pub dns_job: Option<Receiver<Result<lookup::DnsReply, String>>>,
    pub dns_last_query: String,

    pub toast: Option<(String, Instant)>,
    pub last_auto: Instant,

    /// Amostras de estados ativos (sparkline do Dashboard; máx. 100 pontos).
    pub samples: Vec<u64>,
    /// Amostras de eventos do pflog por janela (sparkline da aba Logs).
    pub log_samples: Vec<u64>,
    pub new_logs: usize,
    /// Intervalo do refresh automático em segundos — 'v' acelera: 5→2→1→5.
    pub refresh_secs: u64,
}

impl App {
    pub fn new(store_path: Option<&str>) -> App {
        let store = Store::load(store_path);
        let (ptr_tx, ptr_rx) = channel();
        let notify_cfg = history::History::load_config();
        let mut app = App {
            tab: Tab::Dashboard,
            should_quit: false,
            popup: None,
            popup_scroll: 0,
            filtering: false,
            filter: String::new(),
            selected: 0,
            scroll: 0,
            store,
            pf: pf::refresh(),
            members: HashSet::new(),
            anchor_installed: false,
            persist: boot::persistence_status(),
            states: vec![],
            rules_text: vec![],
            apps: vec![],
            apps_err: None,
            apps_paused: false,
            apps_last: Instant::now(),
            apps_map: false,
            map_rows: vec![],
            map_sel: 0,
            map_expanded: HashSet::new(),
            map_dom_collapsed: HashSet::new(),
            map_search: String::new(),
            map_filtering: false,
            map_total: 0,
            ptrs: HashMap::new(),
            ptr_pending: HashSet::new(),
            ptr_detail: None,
            geo: geo::load().map(Arc::new),
            exceptions: vec![],
            hist: history::History::load(),
            notify: notify_cfg,
            profiles: profiles::load(),
            logs: vec![],
            logs_rx: None,
            logs_err: None,
            logs_last: Instant::now(),
            update_job: None,
            intel_job: None,
            lulu_app: false,
            lulu_files: vec![],
            dns_input: String::new(),
            dns_results: vec![],
            dns_busy: false,
            dns_job: None,
            dns_last_query: String::new(),
            toast: None,
            last_auto: Instant::now(),
            samples: vec![],
            log_samples: vec![],
            new_logs: 0,
            refresh_secs: 5,
            ptr_tx,
            ptr_rx,
        };
        // Migração silenciosa para o anchor v2 (whitelist 'W') quando root
        if let Some(msg) = install::migrate_anchor() {
            app.set_toast(msg);
        }
        app.load_exceptions();
        app.reapply_exceptions();
        app.reload_pf();
        app.reload_rules();
        app.reload_lulu();
        // Sanitização: entradas antigas em faixas reservadas (a firehol_level1
        // trouxe 0.0.0.0/8, 192.168.0.0/16... e bloqueá-las derruba a LAN,
        // o roteador e o DNS). Saem da lista salva agora, de uma vez.
        let reservados = app.store.remove_reserved();
        if reservados > 0 {
            app.store.save().ok();
            app.set_toast(format!(
                "auto: {reservados} faixa(s) reservada(s) (LAN/loopback) removida(s) da blocklist — bloquear a própria rede nunca"
            ));
        }
        // Auto-aplicar: abriu como root e a tabela do anchor tem MENOS
        // endereços que o arquivo? Aplica agora — abrir a TUI já garante o
        // bloqueio (nada de apertar 'P' após cada boot). O daemon de boot
        // resolve o caso geral (sem TUI); isto aqui cobre o resíduo.
        if util::uid() == 0 && !app.store.entries.is_empty() && app.members.len() < app.store.entries.len() {
            let faltavam = app.store.entries.len() - app.members.len();
            let mut okc = 0;
            for a in app.store.entries.iter().map(|e| e.addr.clone()) {
                if pf::table_add(&a).is_ok() {
                    app.members.insert(a);
                    okc += 1;
                }
            }
            app.set_toast(format!(
                "auto: {okc} endereço(s) aplicados à tabela do anchor (faltavam {faltavam})"
            ));
        }
        // Primeira execução (ou blocklist vazia): abre o help de boas-vindas
        if app.store.fresh || app.store.entries.is_empty() {
            app.popup = Some(Popup::Help);
        }
        app
    }

    // ---------- recargas ----------

    pub fn reload_pf(&mut self) {
        self.pf = pf::refresh();
        self.members = pf::table_members().unwrap_or_default();
        self.states = pf::states().unwrap_or_default();
        self.anchor_installed = pf::anchor_installed();
        self.persist = boot::persistence_status();
        push_sample(&mut self.samples, self.pf.total_states as u64);
    }

    pub fn reload_rules(&mut self) {
        self.rules_text = pf::rules().unwrap_or_else(|e| vec![format!("erro: {e}")]);
    }

    pub fn reload_apps(&mut self) {
        match apps::snapshot() {
            Ok(v) => {
                self.apps = v;
                self.apps_err = None;
                self.record_history();
            }
            Err(e) => self.apps_err = Some(e.to_string()),
        }
        self.selected = self.selected.min(self.flat_apps_len().saturating_sub(1));
        self.kick_ptr_lookups();
        if self.apps_map {
            self.rebuild_map();
        }
    }

    /// País (código) de um IP pela base offline; vazio se indisponível.
    pub fn country_of(&self, ip: &str) -> String {
        self.geo.as_ref().and_then(|g| g.lookup(ip)).unwrap_or("").to_string()
    }

    // ---------- situação do IP nas decisões do usuário ----------

    /// Situação de um IP destino para exibir na lista/mapa. Prioridade:
    /// exceção (whitelist) > bloqueado (valendo na tabela) > pendente
    /// (salvo na blocklist, não aplicado) > neutro. CIDRs contam: uma
    /// conexão para 8.8.8.8 com 8.8.8.0/24 na tabela está bloqueada.
    pub fn ip_state(&self, ip: &str) -> IpState {
        let addr = ip.trim().parse::<std::net::IpAddr>().ok();
        let covers = |e: &str| -> bool {
            if e.trim() == ip.trim() {
                return true;
            }
            match addr {
                Some(a) => util::cidr_contains(e, &a),
                None => false,
            }
        };
        if self.exceptions.iter().any(|e| covers(e)) {
            return IpState::Exception;
        }
        if self.members.iter().any(|e| covers(e)) {
            return IpState::Blocked;
        }
        if self.store.entries.iter().any(|e| covers(&e.addr)) {
            return IpState::Pending;
        }
        IpState::Neutral
    }

    /// Atalho: o IP está bloqueado AGORA (na tabela <pfpanel_block>)?
    pub fn ip_blocked(&self, ip: &str) -> bool {
        self.ip_state(ip) == IpState::Blocked
    }

    /// Grava o snapshot atual no histórico + alertas de primeira conexão.
    fn record_history(&mut self) {
        let mut conns: Vec<(String, String, String, u16, String)> = vec![];
        for a in &self.apps {
            for c in &a.conns {
                if let Some(ip) = util::ip_from_endpoint(&c.remote) {
                    let port = apps::port_of(&c.remote).unwrap_or(0);
                    conns.push((a.name.clone(), a.pid.clone(), ip, port, c.state.clone()));
                }
            }
        }
        if conns.is_empty() {
            return;
        }
        let geo = self.geo.clone();
        let country = move |ip: &str| -> String {
            geo.as_ref().and_then(|g| g.lookup(ip)).unwrap_or("").to_string()
        };
        let alerts = self.hist.record(&conns, &country);
        if !alerts.is_empty() {
            if self.notify.notify {
                history::notify_mac(
                    "pf-tui — primeira conexão",
                    &alerts.join("\n"),
                );
            }
            self.set_toast(format!("nova conexão: {}", alerts.join(" · ")));
        }
    }

    /// Resolve nomes reversos (PTR) dos IPs da lista em segundo plano (lote de 16).
    fn kick_ptr_lookups(&mut self) {
        let mut missing: Vec<String> = vec![];
        for a in &self.apps {
            for c in &a.conns {
                if let Some(ip) = util::ip_from_endpoint(&c.remote) {
                    if !self.ptrs.contains_key(&ip)
                        && !self.ptr_pending.contains(&ip)
                        && !missing.contains(&ip)
                    {
                        missing.push(ip);
                    }
                }
            }
        }
        for ip in missing.into_iter().take(16) {
            self.ptr_pending.insert(ip.clone());
            let tx = self.ptr_tx.clone();
            std::thread::spawn(move || {
                let res = match lookup::reverse_names(&ip) {
                    Ok(names) if !names.is_empty() => Some(names.join(", ")),
                    _ => None,
                };
                let _ = tx.send((ip, res));
            });
        }
    }

    pub fn reload_lulu(&mut self) {
        let info = lulu::scan();
        self.lulu_app = info.installed;
        self.lulu_files = info.files;
    }

    pub fn refresh_all(&mut self) {
        self.reload_pf();
        self.reload_rules();
        self.reload_lulu();
        if self.tab == Tab::Apps {
            self.reload_apps();
        }
        if self.tab == Tab::Logs {
            self.logs_started();
        }
        self.set_toast("dados atualizados");
    }

    // ---------- exceções (whitelist) ----------

    fn load_exceptions(&mut self) {
        self.exceptions = std::fs::read_to_string(backup::exceptions_path())
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
            .unwrap_or_default();
    }

    fn save_exceptions(&self) {
        if let Ok(s) = serde_json::to_string_pretty(&self.exceptions) {
            let _ = std::fs::write(backup::exceptions_path(), s);
        }
    }

    /// Coloca as exceções salvas na tabela <pfpanel_allow> (quando há pfctl).
    fn reapply_exceptions(&mut self) {
        for ip in &self.exceptions {
            let _ = pf::allow_add(ip);
        }
    }

    /// Recarrega a lista de exceções a partir da tabela PF (fonte da verdade
    /// quando root; na ausência dela, usa o arquivo salvo).
    pub fn reload_allow(&mut self) {
        match pf::allow_members() {
            Ok(m) if !m.is_empty() => {
                self.exceptions = m.into_iter().collect();
            }
            _ => self.load_exceptions(),
        }
        self.exceptions.sort();
    }

    pub fn add_exception(&mut self, ip: &str) {
        if !self.exceptions.iter().any(|e| e == ip) {
            self.exceptions.push(ip.to_string());
        }
        self.exceptions.sort();
        self.save_exceptions();
        match pf::allow_add(ip) {
            Ok(_) => self.set_toast(format!("{ip} na whitelist — nunca será bloqueado")),
            Err(e) => self.set_toast(format!("{ip} salvo, mas não aplicado ao PF: {e}")),
        }
    }

    pub fn remove_exception(&mut self, ip: &str) {
        self.exceptions.retain(|e| e != ip);
        self.save_exceptions();
        match pf::allow_delete(ip) {
            Ok(_) => self.set_toast(format!("{ip} removido da whitelist")),
            Err(e) => self.set_toast(format!("{ip} removido do arquivo; PF: {e}")),
        }
    }

    // ---------- logs (pflog) ----------

    /// Garante o stream do pflog + snapshot inicial (chamado ao entrar na aba).
    pub fn logs_started(&mut self) {
        if self.logs_rx.is_none() {
            match logs::spawn_stream() {
                Ok(rx) => self.logs_rx = Some(rx),
                Err(_) => self.logs_rx = None,
            }
        }
        // snapshot inicial do arquivo (últimas linhas)
        match logs::snapshot() {
            Ok(rows) => {
                self.logs_err = None;
                let have = self.logs.len();
                let n = rows.len();
                for r in rows {
                    if !self.logs.iter().any(|x| x.raw == r.raw) {
                        self.logs.push(r);
                    }
                }
                if self.logs.len() > 500 {
                    self.logs.drain(0..self.logs.len() - 500);
                }
                if have < self.logs.len() {
                    self.set_toast(format!("pflog: {} evento(s) no total", self.logs.len()));
                }
                let _ = n;
            }
            Err(e) => self.logs_err = Some(e),
        }
        self.logs_last = Instant::now();
    }

    // ---------- perfis ----------

    pub fn profiles_list(&self) -> Vec<String> {
        self.profiles.map.keys().cloned().collect()
    }

    fn save_profile(&mut self, name: &str) {
        let name = name.trim().to_string();
        if name.is_empty() {
            self.set_toast("nome vazio — perfil não salvo");
            return;
        }
        let n = self.store.entries.len();
        self.profiles.map.insert(name.clone(), self.store.entries.clone());
        self.profiles.active = name.clone();
        match profiles::save(&self.profiles) {
            Ok(_) => self.set_toast(format!("perfil '{name}' salvo com {n} entrada(s)")),
            Err(e) => self.set_toast(format!("erro ao salvar perfil: {e}")),
        }
    }

    // ---------- helpers de estado ----------

    pub fn tab_index(&self) -> usize {
        Tab::ALL.iter().position(|t| *t == self.tab).unwrap_or(0)
    }

    pub fn pf_available(&self) -> bool {
        self.pf.error.is_none()
    }

    pub fn set_toast(&mut self, msg: impl Into<String>) {
        self.toast = Some((msg.into(), Instant::now()));
    }

    pub fn open_help(&mut self) {
        self.popup_scroll = 0;
        self.popup = Some(Popup::Help);
    }

    pub fn open_glossary(&mut self) {
        self.popup_scroll = 0;
        self.popup = Some(Popup::Glossary);
    }

    pub fn move_sel(&mut self, delta: i32, len: usize) {
        if len == 0 {
            self.selected = 0;
            return;
        }
        let cur = self.selected as i64 + delta as i64;
        self.selected = cur.clamp(0, len as i64 - 1) as usize;
    }

    fn cycle_tab(&mut self, dir: i32) {
        let n = Tab::ALL.len() as i32;
        let next = (self.tab_index() as i32 + dir + n) % n;
        self.tab = Tab::ALL[next as usize];
        self.selected = 0;
        self.scroll = 0;
        if self.tab == Tab::Apps {
            self.reload_apps();
        } else if self.tab == Tab::Logs {
            self.logs_started();
        } else if self.tab == Tab::Blocklist {
            self.reload_allow();
        }
    }

    pub fn filtered_entries(&self) -> Vec<Entry> {
        let f = self.filter.trim().to_lowercase();
        self.store
            .entries
            .iter()
            .filter(|e| {
                f.is_empty()
                    || e.addr.to_lowercase().contains(&f)
                    || e.origin.to_lowercase().contains(&f)
                    || e.domain
                        .as_deref()
                        .unwrap_or("")
                        .to_lowercase()
                        .contains(&f)
            })
            .cloned()
            .collect()
    }

    fn selected_entry(&self) -> Option<Entry> {
        let list = self.filtered_entries();
        if list.is_empty() {
            None
        } else {
            Some(list[self.selected.min(list.len() - 1)].clone())
        }
    }

    pub fn flat_apps(&self) -> Vec<FlatConn> {
        let mut v = vec![];
        for a in &self.apps {
            for c in &a.conns {
                v.push(FlatConn {
                    app: a.name.clone(),
                    pid: a.pid.clone(),
                    remote: c.remote.clone(),
                    local: c.local.clone(),
                    state: c.state.clone(),
                });
            }
        }
        v
    }

    pub fn flat_apps_len(&self) -> usize {
        self.apps.iter().map(|a| a.conns.len()).sum()
    }

    // ---------- loop ----------

    pub fn on_tick(&mut self) {
        if let Some((_, t)) = &self.toast {
            if t.elapsed() > Duration::from_secs(8) {
                self.toast = None;
            }
        }
        let got = self.dns_job.as_ref().and_then(|rx| rx.try_recv().ok());
        if let Some(res) = got {
            self.dns_busy = false;
            self.dns_job = None;
            self.selected = 0;
            match res {
                Ok(reply) => {
                    self.dns_results = reply.lines;
                    if self.dns_results.is_empty() {
                        self.dns_results.push("(nenhum resultado)".into());
                    }
                }
                Err(e) => self.dns_results = vec![format!("Erro: {e}")],
            }
        }
        if self.tab == Tab::Dashboard && self.last_auto.elapsed() >= Duration::from_secs(self.refresh_secs) {
            self.last_auto = Instant::now();
            self.reload_pf();
        }
        if self.tab == Tab::Apps
            && !self.apps_paused
            && self.apps_last.elapsed() >= Duration::from_secs(self.refresh_secs)
        {
            self.apps_last = Instant::now();
            self.reload_apps();
        }
        if self.tab == Tab::Logs && self.logs_last.elapsed() >= Duration::from_secs(self.refresh_secs.min(2).max(1)) {
            self.logs_last = Instant::now();
            self.reload_pf();
        }
        // janela do sparkline de eventos do pflog (aba Logs)
        if self.logs_last.elapsed() >= Duration::from_secs(self.refresh_secs.min(2).max(1))
            && self.logs_rx.is_some()
        {
            push_sample(&mut self.log_samples, self.new_logs as u64);
            self.new_logs = 0;
        }
        // resultados de PTR chegando das threads
        let mut ptr_novo = false;
        loop {
            let got = self.ptr_rx.try_recv().ok();
            match got {
                Some((ip, res)) => {
                    self.ptr_pending.remove(&ip);
                    self.ptrs.insert(ip, res);
                    ptr_novo = true;
                }
                None => break,
            }
        }
        if ptr_novo && self.apps_map && !self.apps_paused {
            self.rebuild_map(); // nomes novos reagrupam a árvore (congelada em pausa)
        }
        // linhas novas do pflog
        if let Some(rx) = &self.logs_rx {
            let mut novos = 0;
            while let Ok(row) = rx.try_recv() {
                self.logs.push(row);
                novos += 1;
                if novos > 50 {
                    break;
                }
            }
            self.new_logs += novos;
            if novos > 0 && self.logs.len() > 500 {
                self.logs.drain(0..self.logs.len() - 500);
            }
        }
        // 'd': resultado da consulta de detalhe chegou → abre popup
        if self.ptr_detail.is_some() {
            let got = self.ptr_detail.as_ref().unwrap().3.try_recv().ok();
            if let Some(res) = got {
                let (app, remote, ip, _) = self.ptr_detail.take().unwrap();
                let name = match res {
                    Ok(names) if !names.is_empty() => {
                        self.ptrs.insert(ip.clone(), Some(names.join(", ")));
                        Some(names.join(", "))
                    }
                    Ok(_) => {
                        self.ptrs.insert(ip.clone(), None);
                        None
                    }
                    Err(e) => {
                        self.set_toast(format!("falha ao consultar PTR de {ip}: {e}"));
                        return;
                    }
                };
                self.ptr_detail_popup(&app, &remote, &ip, name);
            }
        }
        // laudo whois ('w') pronto → abre popup com tudo
        if let Some((alvo, rx)) = &self.intel_job {
            if let Some(res) = rx.try_recv().ok() {
                let alvo = alvo.clone();
                self.intel_job = None;
                match res {
                    Ok(lines) => self.intel_popup(&alvo, lines),
                    Err(e) => self.popup = Some(Popup::Msg(format!(
                        "Não consegui montar o laudo de '{alvo}':\n{e}\n\nDica: confira a internet e tente de novo ('w')."
                    ))),
                }
            }
        }
        // download de blocklist pública terminou → preview de confirmação
        if let Some(rx) = &self.update_job {
            if let Some(res) = rx.try_recv().ok() {
                self.update_job = None;
                match res {
                    Ok((src, ips)) => {
                        let novos: Vec<String> = ips
                            .into_iter()
                            .filter(|a| !self.store.contains(a))
                            .collect();
                        if novos.is_empty() {
                            self.set_toast(format!(
                                "'{src}': nenhum IP novo — sua blocklist já cobre a lista"
                            ));
                        } else {
                            let n = novos.len();
                            self.popup = Some(Popup::Confirm(ConfirmAction::ApplyUpdate(src, novos)));
                            self.set_toast(format!("blocklist pública: {n} IP(s) novo(s) — confirme no popup"));
                        }
                    }
                    Err(e) => self.set_toast(format!("falha ao baixar blocklist: {e}")),
                }
            }
        }
    }

    // ---------- teclado ----------

    pub fn on_key(&mut self, key: KeyEvent) {
        if key.kind != KeyEventKind::Press {
            return;
        }
        // Popups têm prioridade
        if self.popup.is_some() {
            if matches!(self.popup, Some(Popup::Help) | Some(Popup::Glossary)) {
                match key.code {
                    KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q') | KeyCode::Char('?') => {
                        self.popup = None;
                    }
                    KeyCode::Tab => {
                        self.popup = None;
                        self.cycle_tab(1);
                    }
                    KeyCode::BackTab => {
                        self.popup = None;
                        self.cycle_tab(-1);
                    }
                    KeyCode::Down | KeyCode::Char('j') => self.popup_scroll += 3,
                    KeyCode::Up | KeyCode::Char('k') => {
                        self.popup_scroll = self.popup_scroll.saturating_sub(3)
                    }
                    KeyCode::PageDown => self.popup_scroll += 10,
                    KeyCode::PageUp => self.popup_scroll = self.popup_scroll.saturating_sub(10),
                    _ => {}
                }
                return;
            }
            if matches!(self.popup, Some(Popup::IpInfo { .. })) {
                let (ip, appname) = match &self.popup {
                    Some(Popup::IpInfo { ip, app, .. }) => (ip.clone(), app.clone()),
                    _ => return,
                };
                let mut cmd = match &mut self.popup {
                    Some(Popup::IpInfo { cmd, .. }) => std::mem::take(cmd),
                    _ => String::new(),
                };
                let mut fechar = false;
                match key.code {
                    KeyCode::Esc => self.popup = None,
                    KeyCode::Enter => {
                        if cmd.trim().is_empty() {
                            self.set_toast(
                                "digite um comando: bloquear · desbloquear · remover · exceção",
                            );
                        } else if self.run_ip_command(&ip, &appname, &cmd) {
                            self.popup = None;
                            fechar = true;
                        }
                    }
                    KeyCode::Backspace => {
                        cmd.pop();
                    }
                    // setas/PgUp/PgDn rolam o texto (letras vão pro diálogo)
                    KeyCode::Down => self.popup_scroll += 3,
                    KeyCode::Up => self.popup_scroll = self.popup_scroll.saturating_sub(3),
                    KeyCode::PageDown => self.popup_scroll += 10,
                    KeyCode::PageUp => self.popup_scroll = self.popup_scroll.saturating_sub(10),
                    KeyCode::Char(c) => cmd.push(c),
                    _ => {}
                }
                // devolve o buffer ao popup (a menos que Enter já o fechou)
                if !fechar {
                    if let Some(Popup::IpInfo { cmd: c, .. }) = &mut self.popup {
                        *c = cmd;
                    }
                }
                return;
            }
            if matches!(self.popup, Some(Popup::Msg(_))) {
                match key.code {
                    KeyCode::Enter | KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char(' ') => {
                        self.popup = None;
                    }
                    // laudos whois são longos — popup de mensagem também rola
                    KeyCode::Down | KeyCode::Char('j') => self.popup_scroll += 3,
                    KeyCode::Up | KeyCode::Char('k') => {
                        self.popup_scroll = self.popup_scroll.saturating_sub(3)
                    }
                    KeyCode::PageDown => self.popup_scroll += 10,
                    KeyCode::PageUp => self.popup_scroll = self.popup_scroll.saturating_sub(10),
                    _ => {}
                }
                return;
            }
            if let Some(Popup::Confirm(_)) = self.popup {
                let action = match &self.popup {
                    Some(Popup::Confirm(a)) => a.clone(),
                    _ => return,
                };
                match key.code {
                    KeyCode::Esc => self.popup = None,
                    KeyCode::Enter => {
                        self.popup = None;
                        self.execute(action);
                    }
                    _ => {}
                }
                return;
            }
            if let Some(Popup::Profiles) = self.popup {
                let names = self.profiles_list();
                match key.code {
                    KeyCode::Esc => self.popup = None,
                    KeyCode::Down | KeyCode::Char('j') => {
                        self.move_sel(1, names.len().max(1))
                    }
                    KeyCode::Up | KeyCode::Char('k') => {
                        self.move_sel(-1, names.len().max(1))
                    }
                    KeyCode::Char('s') => {
                        self.popup = Some(Popup::Add(String::new(), InputKind::ProfileName));
                    }
                    KeyCode::Char('x') => {
                        if let Some(name) = names.get(self.selected) {
                            let n = name.clone();
                            self.popup = Some(Popup::Confirm(ConfirmAction::DeleteProfile(n)));
                        }
                    }
                    KeyCode::Enter => {
                        if let Some(name) = names.get(self.selected) {
                            let n = name.clone();
                            self.popup = Some(Popup::Confirm(ConfirmAction::ApplyProfile(n)));
                        }
                    }
                    _ => {}
                }
                return;
            }
            if let Some(Popup::Exceptions) = self.popup {
                let list = self.exceptions.clone();
                match key.code {
                    KeyCode::Esc => {
                        self.popup = None;
                        self.reload_allow();
                    }
                    KeyCode::Down | KeyCode::Char('j') => self.move_sel(1, list.len().max(1)),
                    KeyCode::Up | KeyCode::Char('k') => self.move_sel(-1, list.len().max(1)),
                    KeyCode::Char('x') | KeyCode::Char('d') => {
                        if let Some(ip) = list.get(self.selected) {
                            let ip = ip.clone();
                            self.remove_exception(&ip);
                        }
                    }
                    _ => {}
                }
                return;
            }
            // Popup::Add
            let mut input = match &mut self.popup {
                Some(Popup::Add(s, _)) => std::mem::take(s),
                _ => String::new(),
            };
            let kind = match &self.popup {
                Some(Popup::Add(_, k)) => *k,
                _ => InputKind::BlockAddr,
            };
            match key.code {
                KeyCode::Esc => self.popup = None,
                KeyCode::Backspace => {
                    input.pop();
                }
                KeyCode::Enter => {
                    let q = input.trim().to_string();
                    self.popup = None;
                    if q.is_empty() {
                        return;
                    }
                    match kind {
                        InputKind::BlockAddr => self.apply_add(&q),
                        InputKind::ProfileName => self.save_profile(&q),
                    }
                }
                KeyCode::Char(c) => input.push(c),
                _ => {}
            }
            if let Some(Popup::Add(s, k)) = &mut self.popup {
                *s = input;
                *k = kind;
            }
            return;
        }

        // Mapa de conexões ('M'): captura TODAS as teclas antes dos atalhos
        // globais — com a busca '/' aberta, digitar "mullvad" pulava p/ Logs
        // no 'm', 'q' fechava o app, 'r' disparava refresh e Tab trocava de
        // aba no meio da digitação. Popups (painel 'd') e Ctrl-C seguem
        // funcionando: eles são tratados acima e devolvem o controle aqui.
        if self.tab == Tab::Apps && self.apps_map {
            if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
                self.should_quit = true;
            } else {
                self.handle_map_keys(key.code);
            }
            return;
        }

        // Filtro ativo
        if self.filtering {
            match key.code {
                KeyCode::Esc => {
                    self.filter.clear();
                    self.filtering = false;
                    self.selected = 0;
                }
                KeyCode::Enter => self.filtering = false,
                KeyCode::Backspace => {
                    self.filter.pop();
                    self.selected = 0;
                }
                KeyCode::Char(c) => {
                    self.filter.push(c);
                    self.selected = 0;
                }
                _ => {}
            }
            return;
        }

        // Globais
        match key.code {
            KeyCode::Tab => {
                self.cycle_tab(1);
                return;
            }
            KeyCode::BackTab => {
                self.cycle_tab(-1);
                return;
            }
            KeyCode::Char('?') if self.tab != Tab::Dns => {
                self.open_help();
                return;
            }
            // atalho: tecla n vai direto para a aba n — nunca em campo de
            // texto ativo; a busca '/' do mapa captura tudo antes (ver acima)
            KeyCode::Char(c @ '1'..='7') if self.tab != Tab::Dns => {
                self.tab = Tab::ALL[(c as u8 - b'1') as usize];
                self.selected = 0;
                self.scroll = 0;
                if self.tab == Tab::Apps {
                    self.reload_apps();
                } else if self.tab == Tab::Logs {
                    self.logs_started();
                } else if self.tab == Tab::Blocklist {
                    self.reload_allow();
                }
                return;
            }
            KeyCode::Char('i') if self.tab != Tab::Dns => {
                self.open_glossary();
                return;
            }
            KeyCode::Char('v') if self.tab != Tab::Dns => {
                // velocidade do refresh automático (ver a movimentação mais rápido)
                self.refresh_secs = match self.refresh_secs {
                    5 => 2,
                    2 => 1,
                    _ => 5,
                };
                self.set_toast(format!(
                    "atualização automática: {}s ('v' muda: 5→2→1→5) — Apps, Dashboard, Logs",
                    self.refresh_secs
                ));
                return;
            }
            KeyCode::Char('m') if self.tab != Tab::Dns => {
                // atalho: direto para a movimentação (Logs = pflog + histórico)
                self.tab = Tab::Logs;
                self.selected = 0;
                self.scroll = 0;
                self.logs_started();
                self.set_toast("aba 5 Logs — movimentação em tempo real ('m' de qualquer aba)");
                return;
            }
            KeyCode::F(1) => {
                self.open_help();
                return;
            }
            KeyCode::F(2) => {
                self.open_glossary();
                return;
            }
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.should_quit = true;
                return;
            }
            _ => {}
        }
        if self.tab == Tab::Dns {
            self.handle_dns_key(key);
            return;
        }
        match key.code {
            KeyCode::Char('q') => {
                self.should_quit = true;
                return;
            }
            KeyCode::Char('r') => {
                self.refresh_all();
                return;
            }
            _ => {}
        }
        self.handle_tab_key(key);
    }

    fn handle_dns_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('q') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.should_quit = true;
            }
            KeyCode::Char('r') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.refresh_all();
            }
            KeyCode::Enter => self.dns_start(),
            KeyCode::Esc => {
                self.dns_input.clear();
                self.dns_results.clear();
                self.selected = 0;
            }
            KeyCode::Backspace => {
                self.dns_input.pop();
            }
            KeyCode::Up => self.move_sel(-1, self.dns_results.len()),
            KeyCode::Down => self.move_sel(1, self.dns_results.len()),
            KeyCode::Char('b') => self.block_from_dns(),
            KeyCode::Char('L') => self.leak_test_popup(),
            KeyCode::Char('w') => {
                // laudo whois: usa o que está digitado; se já resolveu antes,
                // reaproveita a última consulta (não precisa digitar de novo)
                let q = if self.dns_input.trim().is_empty() {
                    self.dns_last_query.clone()
                } else {
                    self.dns_input.clone()
                };
                self.intel_start(q);
            }
            KeyCode::F(2) => self.open_glossary(),
            KeyCode::Char(c) => self.dns_input.push(c),
            _ => {}
        }
    }

    fn handle_tab_key(&mut self, key: KeyEvent) {
        match self.tab {
            Tab::Dashboard => match key.code {
                KeyCode::Char('e') => {
                    self.popup = Some(Popup::Confirm(ConfirmAction::TogglePf(!self.pf.enabled)));
                }
                KeyCode::Char('f') => {
                    self.popup = Some(Popup::Confirm(ConfirmAction::FlushTable));
                }
                KeyCode::Char('n') => {
                    self.notify.notify = !self.notify.notify;
                    let _ = history::History::save_config(&self.notify);
                    self.set_toast(format!(
                        "notificações do macOS: {} (alertas de primeira conexão de app)",
                        if self.notify.notify { "LIGADAS" } else { "desligadas" }
                    ));
                }
                KeyCode::Char('S') => self.snapshot_export(),
                KeyCode::Char('R') => self.snapshot_restore(),
                KeyCode::Char('I') => {
                    // persistência no boot: (re)instala o daemon com 1 tecla
                    if util::uid() != 0 {
                        self.set_toast(
                            "a persistência no boot precisa root — rode `sudo pf-tui`",
                        );
                    } else {
                        self.popup = Some(Popup::Confirm(ConfirmAction::InstallDaemon));
                    }
                }
                KeyCode::Down | KeyCode::Char('j') => self.move_sel(1, self.states.len()),
                KeyCode::Up | KeyCode::Char('k') => self.move_sel(-1, self.states.len()),
                _ => {}
            },
            Tab::Blocklist => match key.code {
                KeyCode::Char('/') => self.filtering = true,
                KeyCode::Char('a') | KeyCode::Char('A') => {
                    self.popup = Some(Popup::Add(String::new(), InputKind::BlockAddr))
                }
                KeyCode::Char('d') => {
                    if let Some(e) = self.selected_entry() {
                        self.popup = Some(Popup::Confirm(ConfirmAction::DeleteEntry(e.addr)));
                    }
                }
                KeyCode::Char('p') => {
                    if let Some(e) = self.selected_entry() {
                        self.push_addr(&e.addr);
                    }
                }
                KeyCode::Char('P') => self.push_all(),
                KeyCode::Char('u') => {
                    if let Some(e) = self.selected_entry() {
                        self.popup = Some(Popup::Confirm(ConfirmAction::UnpushEntry(e.addr)));
                    }
                }
                KeyCode::Char('D') => {
                    if self.store.entries.iter().any(|e| e.domain.is_some()) {
                        self.popup = Some(Popup::Confirm(ConfirmAction::RefreshDomains));
                    } else {
                        self.set_toast("nenhuma entrada de domínio para re-resolver");
                    }
                }
                KeyCode::Char('o') => {
                    self.selected = 0;
                    self.popup = Some(Popup::Profiles);
                }
                KeyCode::Char('U') => self.update_blocklist_start(),
                KeyCode::Char('x') => {
                    self.reload_allow();
                    self.selected = 0;
                    self.popup = Some(Popup::Exceptions);
                }
                KeyCode::Enter => self.show_entry_details(),
                KeyCode::Down | KeyCode::Char('j') => self.move_sel(1, self.filtered_entries().len()),
                KeyCode::Up | KeyCode::Char('k') => self.move_sel(-1, self.filtered_entries().len()),
                _ => {}
            },
            Tab::Apps => {
                if self.apps_map {
                    self.handle_map_keys(key.code);
                } else {
                    match key.code {
                        KeyCode::Char('M') => self.enter_map(),
                        KeyCode::Char('p') => self.toggle_pause(),
                        KeyCode::Char('b') => self.block_from_apps(),
                        KeyCode::Char('B') => self.block_app_all(),
                        KeyCode::Char('W') => self.block_app_except(),
                        KeyCode::Char('k') => self.kill_state(),
                        KeyCode::Char('d') => self.resolve_app_conn(),
                        KeyCode::Char('w') => {
                            // laudo whois do IP da conexão selecionada
                            let flat = self.flat_apps();
                            if flat.is_empty() {
                                self.set_toast("nenhuma conexão remota — pressione r para atualizar");
                            } else {
                                let conn = flat[self.selected.min(flat.len() - 1)].clone();
                                match util::ip_from_endpoint(&conn.remote) {
                                    Some(ip) => self.intel_start(ip),
                                    None => self.set_toast("não consegui extrair o IP do endpoint"),
                                }
                            }
                        }
                        KeyCode::Char('g') => {
                            self.geo = geo::load().map(Arc::new);
                            self.set_toast(match &self.geo {
                                Some(_) => "base de países recarregada (coluna País ativa)".to_string(),
                                None => format!(
                                    "sem base de países — rode ./update-geoip.sh (arquivo esperado em {})",
                                    geo::primary_path()
                                ),
                            });
                        }
                        KeyCode::Enter => self.show_conn_details(),
                        KeyCode::Down | KeyCode::Char('j') => self.move_sel(1, self.flat_apps_len()),
                        KeyCode::Up | KeyCode::Char('h') => self.move_sel(-1, self.flat_apps_len()),
                        _ => {}
                    }
                }
            },
            Tab::Logs => match key.code {
                KeyCode::Down | KeyCode::Char('j') => {
                    self.scroll = (self.scroll + 1).min(self.logs.len().saturating_sub(1));
                }
                KeyCode::Up | KeyCode::Char('k') => self.scroll = self.scroll.saturating_sub(1),
                KeyCode::PageDown => {
                    self.scroll = (self.scroll + 10).min(self.logs.len().saturating_sub(1));
                }
                KeyCode::PageUp => self.scroll = self.scroll.saturating_sub(10),
                KeyCode::Char('E') => self.export_history(),
                KeyCode::Char('l') => {
                    // religa o stream (caso o tcpdump tenha morrido)
                    self.logs_rx = None;
                    self.logs_started();
                    self.set_toast("stream do pflog reiniciado");
                }
                _ => {}
            },
            Tab::Rules => match key.code {
                KeyCode::Down | KeyCode::Char('j') => {
                    self.scroll = (self.scroll + 1).min(self.rules_text.len().saturating_sub(1));
                }
                KeyCode::Up | KeyCode::Char('k') => self.scroll = self.scroll.saturating_sub(1),
                KeyCode::PageDown => {
                    self.scroll = (self.scroll + 10).min(self.rules_text.len().saturating_sub(1));
                }
                KeyCode::PageUp => self.scroll = self.scroll.saturating_sub(10),
                _ => {}
            },
            _ => {}
        }
    }

    // ---------- ações ----------

    fn apply_add(&mut self, q: &str) {
        if util::is_ip_or_cidr(q) {
            self.add_entry(q.trim().to_string(), "manual".into(), None);
        } else {
            self.set_toast(format!("resolvendo '{q}'... (pode levar alguns segundos)"));
            match lookup::resolve(q) {
                Ok(reply) if !reply.ips.is_empty() => {
                    let mut n = 0;
                    for ip in &reply.ips {
                        if self.add_entry_quiet(ip.clone(), format!("dns:{q}"), Some(q.to_string())) {
                            n += 1;
                        }
                    }
                    self.store.save().ok();
                    self.set_toast(format!("'{q}' → {n} IP(s) adicionado(s) à blocklist"));
                }
                Ok(_) => self.set_toast(format!("'{q}' não resolveu para nenhum IP")),
                Err(e) => self.popup = Some(Popup::Msg(format!("Falha ao resolver '{q}':\n{e}"))),
            }
        }
    }

    fn add_entry_quiet(&mut self, addr: String, origin: String, domain: Option<String>) -> bool {
        if self.store.contains(&addr) {
            return false;
        }
        self.store.entries.push(Entry {
            addr,
            origin,
            domain,
            added_at: util::now(),
            comment: String::new(),
        });
        true
    }

    fn add_entry(&mut self, addr: String, origin: String, domain: Option<String>) {
        if self.store.contains(&addr) {
            self.set_toast(format!("{addr} já está na blocklist"));
            return;
        }
        self.add_entry_quiet(addr.clone(), origin, domain);
        self.store.save().ok();
        self.push_addr(&addr);
    }

    fn push_addr(&mut self, addr: &str) {
        match pf::table_add(addr) {
            Ok(msg) => {
                self.members.insert(addr.to_string());
                self.set_toast(format!("{addr}: {}", msg.trim()));
            }
            Err(e) => self.set_toast(format!("{addr} salvo, mas NÃO aplicado ao PF: {e}")),
        }
    }

    fn push_all(&mut self) {
        let addrs: Vec<String> = self.store.entries.iter().map(|e| e.addr.clone()).collect();
        let mut ok = 0;
        for a in &addrs {
            if pf::table_add(a).is_ok() {
                self.members.insert(a.clone());
                ok += 1;
            }
        }
        self.set_toast(format!("{ok}/{} endereço(s) aplicado(s) à tabela", addrs.len()));
    }

    /// Executa um comando do diálogo do painel de IP ('d'). Devolve true se o
    /// comando foi reconhecido (o popup fecha); false mantém o diálogo aberto.
    ///   bloquear    → salva na blocklist E aplica à tabela (igual 'b')
    ///   desbloquear → tira SÓ da tabela PF (continua salvo na blocklist)
    ///   remover     → apaga da blocklist E desbloqueia (não sobra nada)
    ///   exceção     → whitelist: nunca mais bloqueado (sai das outras listas)
    fn run_ip_command(&mut self, ip: &str, appname: &str, input: &str) -> bool {
        let Some(cmd) = match_command(input) else {
            let hits: Vec<&str> = {
                let i = deaccent(input.trim());
                COMANDOS_IP
                    .iter()
                    .filter(|(k, _)| k.starts_with(&i))
                    .map(|(_, v)| *v)
                    .collect()
            };
            if hits.len() > 1 {
                self.set_toast(format!(
                    "\"{input}\" é ambíguo — continue digitando: {}",
                    hits.join(" · ")
                ));
            } else {
                self.set_toast(format!(
                    "não conheço \"{input}\" — digite: bloquear · desbloquear · remover · exceção"
                ));
            }
            return false;
        };
        match cmd {
            "bloquear" => {
                if apps::is_local_ip(ip) {
                    self.set_toast(format!(
                        "{ip} é loopback/rede local — bloquear não faz sentido (risco de quebrar a LAN)"
                    ));
                } else if self.members.contains(ip) && self.store.contains(ip) {
                    self.set_toast(format!("{ip} já está bloqueado"));
                } else {
                    self.add_entry(ip.to_string(), format!("app:{appname}"), None);
                }
            }
            "desbloquear" => {
                if self.members.contains(ip) {
                    match pf::table_delete(ip) {
                        Ok(_) => {
                            self.members.remove(ip);
                            self.set_toast(format!(
                                "{ip} desbloqueado — mas AINDA salvo na blocklist ('remover' apaga de vez; 'P' na aba 2 reaplica)"
                            ));
                        }
                        Err(e) => self.set_toast(format!("erro ao desbloquear {ip}: {e}")),
                    }
                } else {
                    self.set_toast(format!(
                        "{ip} não está bloqueado AGORA {}",
                        if self.store.contains(ip) { "(só pendente na blocklist — 'remover' limpa)" } else { "(nada a desfazer)" }
                    ));
                }
            }
            "remover" => {
                let had = self.store.contains(ip);
                self.store.remove(ip);
                self.store.save().ok();
                let _ = pf::table_delete(ip);
                self.members.remove(ip);
                self.set_toast(if had {
                    format!("{ip} removido da blocklist E desbloqueado")
                } else {
                    format!("{ip} não estava na blocklist — desbloqueado (se estava na tabela)")
                });
            }
            "exceção" => {
                // não pode ser bloqueado E exceção ao mesmo tempo
                if self.store.contains(ip) {
                    self.store.remove(ip);
                    self.store.save().ok();
                }
                let _ = pf::table_delete(ip);
                self.members.remove(ip);
                self.add_exception(ip);
            }
            _ => unreachable!("comando desconhecido"),
        }
        if self.apps_map {
            self.rebuild_map();
        }
        true
    }

    fn execute(&mut self, action: ConfirmAction) {
        match action {
            ConfirmAction::DeleteEntry(addr) => {
                self.store.remove(&addr);
                self.store.save().ok();
                let msg = match pf::table_delete(&addr) {
                    Ok(m) => m,
                    Err(e) => format!("(PF: {e})"),
                };
                self.members.remove(&addr);
                self.selected = self.selected.min(self.filtered_entries().len().saturating_sub(1));
                self.set_toast(format!("{addr} removido da blocklist {msg}"));
            }
            ConfirmAction::UnpushEntry(addr) => match pf::table_delete(&addr) {
                Ok(m) => {
                    self.members.remove(&addr);
                    self.set_toast(format!("{addr} retirado da tabela ({})", m.trim()));
                }
                Err(e) => self.set_toast(format!("erro: {e}")),
            },
            ConfirmAction::TogglePf(on) => match pf::set_enabled(on) {
                Ok(m) => {
                    self.reload_pf();
                    self.set_toast(format!("PF {}: {}", if on { "ativado" } else { "desativado" }, m.trim()));
                }
                Err(e) => self.set_toast(format!("erro ao alterar PF: {e}")),
            },
            ConfirmAction::FlushTable => match pf::flush_table() {
                Ok(_) => {
                    self.members.clear();
                    self.set_toast("tabela esvaziada — entradas salvas mantidas (use P para reaplicar)");
                }
                Err(e) => self.set_toast(format!("erro ao esvaziar tabela: {e}")),
            },
            ConfirmAction::RefreshDomains => self.refresh_domains(),
            ConfirmAction::KillState(ip, app) => match pf::kill_states(&ip) {
                Ok(_) => {
                    self.reload_pf();
                    self.set_toast(format!("conexões ativas com {ip} ({app}) derrubadas — o app pode tentar reconectar"));
                }
                Err(e) => self.set_toast(format!("erro ao derrubar estados de {ip}: {e}")),
            },
            ConfirmAction::BlockAppExcept(ips, exc, app) => {
                let mut n = 0;
                for ip in &ips {
                    if self.add_entry_quiet(ip.clone(), format!("app:{app}"), None) {
                        n += 1;
                    }
                }
                self.store.save().ok();
                self.push_all();
                if !exc.is_empty() {
                    self.add_exception(&exc);
                }
                self.set_toast(format!(
                    "'{app}': {n} IP(s) bloqueado(s) · exceção mantida: {exc} (nunca será bloqueado)"
                ));
            }
            ConfirmAction::ApplyProfile(name) => {
                if let Some(entries) = self.profiles.map.get(&name).cloned() {
                    let n = entries.len();
                    self.store.entries = entries;
                    self.store.save().ok();
                    self.profiles.active = name.clone();
                    profiles::save(&self.profiles).ok();
                    self.push_all();
                    self.set_toast(format!("perfil '{name}' aplicado: {n} entrada(s) na blocklist"));
                    self.reload_pf();
                }
            }
            ConfirmAction::DeleteProfile(name) => {
                self.profiles.map.remove(&name);
                profiles::save(&self.profiles).ok();
                if self.profiles.active == name {
                    self.profiles.active.clear();
                    profiles::save(&self.profiles).ok();
                }
                self.set_toast(format!("perfil '{name}' apagado"));
            }
            ConfirmAction::ApplyUpdate(src, ips) => {
                let mut n = 0;
                for ip in &ips {
                    if self.add_entry_quiet(ip.clone(), format!("list:{src}"), None) {
                        n += 1;
                    }
                }
                self.store.save().ok();
                self.push_all();
                self.set_toast(format!(
                    "'{src}': +{n} IP(s) bloqueado(s) · desfazer: aba 2, filtre por '{src}' e remova"
                ));
                self.reload_pf();
            }
            ConfirmAction::InstallDaemon => match boot::install_daemon() {
                Ok(m) => {
                    self.persist = boot::persistence_status();
                    self.popup = Some(Popup::Msg(format!(
                        "Persistência no boot INSTALADA\n\n{}\n\nAo ligar o Mac o PF é ativado e a blocklist INTEIRA é\naplicada automaticamente (relatório em /var/log/pf-tui-boot.log).\nSe você tinha um script próprio com pfctl -E, pode removê-lo:\no daemon cuida de tudo.",
                        m
                    )));
                }
                Err(e) => self.popup = Some(Popup::Msg(format!(
                    "Falha ao instalar o daemon de boot:\n{e}\n\nAlternativa manual: `sudo pf-tui --install`"
                ))),
            },
            ConfirmAction::RestoreSnapshot(dir) => match backup::restore(std::path::Path::new(&dir), &mut self.store) {
                Ok(resumo) => {
                    self.reload_pf();
                    self.load_exceptions();
                    self.reapply_exceptions();
                    self.profiles = profiles::load();
                    self.set_toast(format!("snapshot restaurado: {resumo}"));
                }
                Err(e) => self.set_toast(format!("falha ao restaurar: {e}")),
            },
        }
    }

    fn refresh_domains(&mut self) {
        let domains: Vec<String> = self
            .store
            .entries
            .iter()
            .filter_map(|e| e.domain.clone())
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        let mut added = 0;
        let mut errs: Vec<String> = vec![];
        for d in &domains {
            match lookup::resolve(d) {
                Ok(reply) if !reply.ips.is_empty() => {
                    self.store
                        .entries
                        .retain(|e| e.domain.as_deref() != Some(d.as_str()));
                    for ip in &reply.ips {
                        if self.add_entry_quiet(ip.clone(), format!("dns:{d}"), Some(d.clone())) {
                            added += 1;
                        }
                    }
                }
                Ok(_) => errs.push(format!("{d}: sem IPs")),
                Err(e) => errs.push(format!("{d}: {e}")),
            }
        }
        self.store.save().ok();
        self.push_all();
        let suffix = if errs.is_empty() {
            String::new()
        } else {
            format!(" · erros: {}", errs.join("; "))
        };
        self.set_toast(format!("domínios re-resolvidos: +{added} novos{suffix}"));
    }

    fn show_entry_details(&mut self) {
        let e = match self.selected_entry() {
            Some(e) => e,
            None => return,
        };
        let mut lines = vec![
            format!("Endereço:    {}", e.addr),
            format!("Origem:      {}", e.origin),
            format!("Domínio:     {}", e.domain.unwrap_or_else(|| "—".into())),
            format!("Adicionado:  {}", e.added_at),
            format!(
                "Status PF:   {}",
                if self.members.contains(&e.addr) { "ativo" } else { "pendente (não está na tabela)" }
            ),
        ];
        let first = e.addr.split('/').next().unwrap_or("");
        if let Ok(ip) = first.parse::<IpAddr>() {
            lines.push(format!("Tipo:        {}", if e.addr.contains('/') { "rede (CIDR)" } else { "IP individual" }));
            match lookup::reverse_names(&ip.to_string()) {
                Ok(names) if !names.is_empty() => {
                    lines.push(format!("PTR:         {}", names.join(", ")))
                }
                _ => lines.push("PTR:         (sem registro reverso)".into()),
            }
            let cc = self.country_of(&ip.to_string());
            if !cc.is_empty() {
                lines.push(format!("País:        {} ({})", cc, geo::country_name(&cc)));
            }
        } else {
            lines.push("Tipo:        inválido".into());
        }
        if self.exceptions.contains(&e.addr) {
            lines.push("Whitelist:   SIM — este IP nunca será bloqueado (exceção)".into());
        }
        if !e.comment.is_empty() {
            lines.push(format!("Comentário:  {}", e.comment));
        }
        self.popup = Some(Popup::Msg(lines.join("\n")));
    }

    fn block_from_apps(&mut self) {
        let flat = self.flat_apps();
        if flat.is_empty() {
            self.set_toast("nenhuma conexão remota — pressione r para atualizar");
            return;
        }
        let idx = self.selected.min(flat.len() - 1);
        let conn = &flat[idx];
        let ip = match util::ip_from_endpoint(&conn.remote) {
            Some(ip) => ip,
            None => {
                self.set_toast("não consegui extrair o IP do endpoint");
                return;
            }
        };
        if apps::is_local_ip(&ip) {
            self.set_toast(format!("{ip} é loopback/rede local — bloquear não faz sentido (risco de quebrar a LAN)"));
            return;
        }
        let appname = conn.app.clone();
        self.add_entry(ip, format!("app:{appname}"), None);
    }

    /// Bloqueia todos os IPs de destino do app da conexão selecionada (ignora IPs locais/LAN).
    fn block_app_all(&mut self) {
        let flat = self.flat_apps();
        if flat.is_empty() {
            self.set_toast("nenhuma conexão remota — pressione r para atualizar");
            return;
        }
        let idx = self.selected.min(flat.len() - 1);
        let appname = flat[idx].app.clone();
        let conns: Vec<FlatConn> = flat.into_iter().filter(|c| c.app == appname).collect();
        let mut novos: Vec<String> = vec![];
        let mut ignorados = 0;
        for c in &conns {
            let ip = match util::ip_from_endpoint(&c.remote) {
                Some(ip) => ip,
                None => continue,
            };
            if apps::is_local_ip(&ip) || self.store.contains(&ip) || novos.contains(&ip) {
                ignorados += 1;
                continue;
            }
            novos.push(ip);
        }
        if novos.is_empty() {
            self.set_toast(format!(
                "'{appname}': nada novo para bloquear ({} IP(s) locais/já bloqueados)",
                ignorados
            ));
            return;
        }
        let n = novos.len();
        for ip in &novos {
            self.add_entry_quiet(ip.clone(), format!("app:{appname}"), None);
        }
        self.store.save().ok();
        self.push_all();
        self.set_toast(format!("'{appname}': {n} IP(s) bloqueado(s) · {ignorados} local(is)/já bloqueado(s) ignorado(s)"));
    }

    /// 'W' na aba Apps: bloqueia TODOS os IPs de destino do app EXCETO o IP da
    /// conexão selecionada, que vira exceção (whitelist <pfpanel_allow>).
    /// Caso típico: app usa CDN — você bloqueia a telemetria e mantém o serviço.
    fn block_app_except(&mut self) {
        let flat = self.flat_apps();
        if flat.is_empty() {
            self.set_toast("nenhuma conexão remota — pressione r para atualizar");
            return;
        }
        let idx = self.selected.min(flat.len() - 1);
        let sel = flat[idx].clone();
        let exc_ip = match util::ip_from_endpoint(&sel.remote) {
            Some(ip) => ip,
            None => {
                self.set_toast("não consegui extrair o IP do endpoint");
                return;
            }
        };
        if apps::is_local_ip(&exc_ip) {
            self.set_toast("o IP de exceção é local — escolha uma conexão com destino na internet");
            return;
        }
        let appname = sel.app.clone();
        let mut ips: Vec<String> = vec![];
        for c in flat.iter().filter(|c| c.app == appname) {
            let ip = match util::ip_from_endpoint(&c.remote) {
                Some(ip) => ip,
                None => continue,
            };
            if apps::is_local_ip(&ip) || ip == exc_ip || ips.contains(&ip) {
                continue;
            }
            ips.push(ip);
        }
        if ips.is_empty() {
            self.set_toast(format!(
                "'{appname}' só tem este IP — use 'b' para bloquear apenas ele"
            ));
            return;
        }
        self.popup = Some(Popup::Confirm(ConfirmAction::BlockAppExcept(
            ips, exc_ip, appname,
        )));
    }

    // ---------- mapa de conexões ('M' na aba Apps) ----------

    /// IP + app da linha selecionada no mapa (None em nós de agrupamento).
    fn map_ip_sel(&self) -> Option<(String, String)> {
        let row = self.map_rows.get(self.map_sel)?;
        if row.kind == map::Kind::Ip && !row.ip.is_empty() {
            Some((row.ip.clone(), row.app.clone()))
        } else {
            None
        }
    }

    pub fn enter_map(&mut self) {
        self.apps_map = true;
        // cada entrada no mapa começa com a árvore toda FECHADA por app
        self.map_expanded.clear();
        self.map_dom_collapsed.clear();
        self.map_search.clear();
        self.map_filtering = false;
        self.map_sel = 0;
        self.rebuild_map();
        self.set_toast(
            "mapa — Enter abre o app · Enter/painel 'd' numa linha de IP (bloquear · desbloquear · remover · exceção) · 'p' pausa o ao vivo · 'u' desbloqueia · 'D' remove · '/' busca · 'M' volta",
        );
    }

    /// Reconstrói a árvore (snapshot lsof + histórico + PTRs novos). Barato:
    /// trabalha com no máximo algumas milhares de linhas do history.jsonl.
    /// Com busca ativa, abre tudo (show_all) e mantém só as linhas que casam
    /// (+ o nó App pai de cada resultado, para a árvore não perder o contexto).
    pub fn rebuild_map(&mut self) {
        let blocked: HashSet<String> = self.members.clone();
        let allowed: HashSet<String> = self.exceptions.iter().cloned().collect();
        let apps = self.apps.clone();
        let hist = self.hist.rows.clone();
        let ptrs = self.ptrs.clone();
        let geo = self.geo.clone();
        let country_of = move |ip: &str| -> String {
            geo.as_ref().and_then(|g| g.lookup(ip)).unwrap_or("").to_string()
        };
        let filtro = self.map_search.trim().to_lowercase();
        self.map_rows = map::build(
            &apps,
            &hist,
            &ptrs,
            &blocked,
            &allowed,
            &country_of,
            &self.map_expanded,
            &self.map_dom_collapsed,
            !filtro.is_empty(),
        );
        self.map_total = self.map_rows.len();
        if !filtro.is_empty() {
            let mut manter: Vec<bool> = self.map_rows.iter().map(|r| r.matches(&filtro)).collect();
            // mantém o pai (App e domínio) de cada resultado para a árvore ter contexto
            let mut last_dom: Option<usize> = None;
            for i in 0..self.map_rows.len() {
                let row = &self.map_rows[i];
                match row.kind {
                    map::Kind::App => last_dom = None,
                    map::Kind::Domain => last_dom = Some(i),
                    map::Kind::Ip => {}
                }
                if !manter[i] {
                    continue;
                }
                if row.kind == map::Kind::Ip {
                    if let Some(d) = last_dom {
                        manter[d] = true;
                    }
                }
                // sobe até o nó App deste app e mantém
                for j in (0..i).rev() {
                    if self.map_rows[j].kind == map::Kind::App && self.map_rows[j].app == row.app {
                        manter[j] = true;
                        break;
                    }
                }
            }
            let mut rows = Vec::new();
            for (r, k) in self.map_rows.drain(..).zip(manter) {
                if k {
                    rows.push(r);
                }
            }
            self.map_rows = rows;
        }
        self.map_sel = self.map_sel.min(self.map_rows.len().saturating_sub(1));
    }

    fn handle_map_keys(&mut self, code: KeyCode) {
        // modo de busca: digita filtra em tempo real; Enter fixa; Esc limpa
        if self.map_filtering {
            match code {
                KeyCode::Esc => {
                    self.map_filtering = false;
                    self.map_search.clear();
                    self.map_sel = 0;
                    self.rebuild_map();
                }
                KeyCode::Enter => self.map_filtering = false,
                KeyCode::Backspace => {
                    self.map_search.pop();
                    self.map_sel = 0;
                    self.rebuild_map();
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    self.map_sel = (self.map_sel + 1).min(self.map_rows.len().saturating_sub(1));
                }
                KeyCode::Up | KeyCode::Char('k') => self.map_sel = self.map_sel.saturating_sub(1),
                KeyCode::Char(c) => {
                    self.map_search.push(c);
                    self.map_sel = 0;
                    self.rebuild_map();
                }
                _ => {}
            }
            return;
        }
        match code {
            KeyCode::Char('q') => self.should_quit = true,
            KeyCode::Char('r') => self.rebuild_map(),
            KeyCode::Char('?') => self.open_help(),
            KeyCode::Char('M') => {
                self.apps_map = false;
                self.selected = self.selected.min(self.flat_apps_len().saturating_sub(1));
            }
            KeyCode::Esc => {
                // Esc primeiro limpa a busca; sem busca, sai do mapa
                if !self.map_search.is_empty() {
                    self.map_search.clear();
                    self.map_sel = 0;
                    self.rebuild_map();
                } else {
                    self.apps_map = false;
                    self.selected = self.selected.min(self.flat_apps_len().saturating_sub(1));
                }
            }
            KeyCode::Char('/') => {
                self.map_filtering = true;
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.map_sel = (self.map_sel + 1).min(self.map_rows.len().saturating_sub(1));
            }
            KeyCode::Up | KeyCode::Char('k') => self.map_sel = self.map_sel.saturating_sub(1),
            KeyCode::PageDown => {
                self.map_sel = (self.map_sel + 10).min(self.map_rows.len().saturating_sub(1));
            }
            KeyCode::PageUp => self.map_sel = self.map_sel.saturating_sub(10),
            KeyCode::Enter | KeyCode::Right | KeyCode::Left => {
                let Some(r) = self.map_rows.get(self.map_sel) else {
                    return;
                };
                // linha de IP: abre o PAINEL do IP — detalhes + diálogo de comando
                // (bloquear · desbloquear · remover · exceção — digitar e Enter)
                if r.kind == map::Kind::Ip {
                    self.map_resolve();
                    return;
                }
                if !r.has_children {
                    return;
                }
                match r.kind {
                    map::Kind::App => {
                        let k = r.key.clone();
                        if code == KeyCode::Left {
                            self.map_expanded.remove(&k); // recolhe
                        } else if !self.map_expanded.remove(&k) {
                            self.map_expanded.insert(k); // abre (Enter/→)
                        }
                    }
                    map::Kind::Domain => {
                        let k = r.key.clone();
                        if code == KeyCode::Right {
                            self.map_dom_collapsed.remove(&k); // abre
                        } else if !self.map_dom_collapsed.remove(&k) {
                            self.map_dom_collapsed.insert(k); // fecha (Enter/←)
                        }
                    }
                    map::Kind::Ip => {}
                }
                self.rebuild_map();
            }
            KeyCode::Char('A') => {
                // expande tudo: todos os apps abertos e nenhum domínio fechado
                for r in &self.map_rows {
                    if r.kind == map::Kind::App {
                        self.map_expanded.insert(r.key.clone());
                    }
                }
                self.map_dom_collapsed.clear();
                self.rebuild_map();
            }
            KeyCode::Char('a') => {
                // recolhe tudo de volta ao estado inicial (uma linha por app)
                self.map_expanded.clear();
                self.map_dom_collapsed.clear();
                self.map_sel = 0;
                self.rebuild_map();
            }
            KeyCode::Char('b') => self.map_block(),
            KeyCode::Char('u') => self.map_unblock(),
            KeyCode::Char('D') => self.map_remove(),
            KeyCode::Char('B') => self.map_block_app_all(),
            KeyCode::Char('W') => self.map_block_app_except(),
            KeyCode::Char('x') => self.map_toggle(),
            KeyCode::Char('K') => self.map_kill(),
            KeyCode::Char('p') => self.toggle_pause(),
            KeyCode::Char('d') => self.map_resolve(),
            KeyCode::Char('w') => match self.map_ip_sel() {
                Some((ip, _)) => self.intel_start(ip),
                None => self.set_toast("selecione uma linha de IP (nó mais fundo da árvore)"),
            },
            KeyCode::Char('g') => {
                self.geo = geo::load().map(Arc::new);
                self.rebuild_map();
                self.set_toast(match &self.geo {
                    Some(_) => "base de países recarregada".to_string(),
                    None => "sem base de países — rode ./update-geoip.sh".to_string(),
                });
            }
            _ => {}
        }
    }

    fn map_block(&mut self) {
        let Some((ip, appname)) = self.map_ip_sel() else {
            self.set_toast("selecione uma linha de IP (nó mais fundo da árvore)");
            return;
        };
        if apps::is_local_ip(&ip) {
            self.set_toast(format!(
                "{ip} é loopback/rede local — bloquear não faz sentido (risco de quebrar a LAN)"
            ));
            return;
        }
        self.add_entry(ip, format!("app:{appname}"), None);
        self.reload_pf();
        self.rebuild_map();
    }

    /// 'p' na aba Apps (lista e mapa): pausa/retoma o "ao vivo". Pausado, o
    /// lsof para de rodar e a árvore para de se reagrupar — dá pra parar em
    /// cima de uma linha e agir (bloquear/desbloquear) com calma.
    fn toggle_pause(&mut self) {
        self.apps_paused = !self.apps_paused;
        self.set_toast(if self.apps_paused {
            "pausado — dados congelados ('p' retoma · 'r' atualiza na força)".to_string()
        } else {
            "retomado — atualizações ao vivo de volta".to_string()
        });
    }

    /// 'u' no mapa: desbloqueia o IP selecionado — tira SÓ da tabela do PF;
    /// continua salvo na blocklist ('D' apaga de vez, 'P' na aba 2 reaplica).
    fn map_unblock(&mut self) {
        let Some((ip, _)) = self.map_ip_sel() else {
            self.set_toast("selecione uma linha de IP (nó mais fundo da árvore)");
            return;
        };
        if !self.members.contains(&ip) {
            self.set_toast(format!("{ip} não está bloqueado (nada a desfazer)"));
            return;
        }
        match pf::table_delete(&ip) {
            Ok(m) => {
                self.members.remove(&ip);
                self.set_toast(format!(
                    "{ip} desbloqueado — ainda salvo na blocklist ('D' remove de vez) · {}",
                    m.trim()
                ));
                self.rebuild_map();
            }
            Err(e) => self.set_toast(format!("erro ao desbloquear {ip}: {e}")),
        }
    }

    /// 'D' no mapa: remove o IP selecionado DE VEZ — sai da blocklist
    /// (arquivo) e da tabela do PF. É o "desfazer" completo de um 'b'.
    fn map_remove(&mut self) {
        let Some((ip, _)) = self.map_ip_sel() else {
            self.set_toast("selecione uma linha de IP (nó mais fundo da árvore)");
            return;
        };
        let had = self.store.contains(&ip);
        self.store.remove(&ip);
        self.store.save().ok();
        let msg = pf::table_delete(&ip)
            .map(|m| m.trim().to_string())
            .unwrap_or_default();
        self.members.remove(&ip);
        self.set_toast(if had {
            format!("{ip} removido da blocklist e desbloqueado {msg}")
        } else {
            format!("{ip} não estava na blocklist — apenas desbloqueado {msg}")
        });
        self.rebuild_map();
    }

    /// Árvore completa (tudo aberto), independente dos nós fechados/agora.
    /// Usada pelas ações 'B'/'W' que precisam ver TODOS os IPs de um app,
    /// mesmo com a árvore fechada por padrão.
    fn map_full_tree(&self) -> Vec<map::MapRow> {
        let blocked: HashSet<String> = self.members.clone();
        let allowed: HashSet<String> = self.exceptions.iter().cloned().collect();
        let apps = self.apps.clone();
        let hist = self.hist.rows.clone();
        let ptrs = self.ptrs.clone();
        let geo = self.geo.clone();
        let country_of = move |ip: &str| -> String {
            geo.as_ref().and_then(|g| g.lookup(ip)).unwrap_or("").to_string()
        };
        map::build(
            &apps,
            &hist,
            &ptrs,
            &blocked,
            &allowed,
            &country_of,
            &HashSet::new(),
            &HashSet::new(),
            true,
        )
    }

    /// 'B' no mapa: bloqueia todos os IPs do app selecionado (exceto locais).
    fn map_block_app_all(&mut self) {
        let Some(r) = self.map_rows.get(self.map_sel) else {
            return;
        };
        let appname = r.app.clone();
        let mut novos: Vec<String> = vec![];
        for row in self.map_full_tree() {
            if row.kind == map::Kind::Ip
                && row.app == appname
                && !apps::is_local_ip(&row.ip)
                && !self.store.contains(&row.ip)
                && !novos.contains(&row.ip)
            {
                novos.push(row.ip.clone());
            }
        }
        if novos.is_empty() {
            self.set_toast(format!(
                "'{appname}': nada novo para bloquear (todos locais/já bloqueados)"
            ));
            return;
        }
        let n = novos.len();
        for ip in &novos {
            self.add_entry_quiet(ip.clone(), format!("app:{appname}"), None);
        }
        self.store.save().ok();
        self.push_all();
        self.reload_pf();
        self.rebuild_map();
        self.set_toast(format!("'{appname}': {n} IP(s) bloqueado(s) via mapa"));
    }

    /// 'W' no mapa: bloqueia o app INTEIRO mantendo o IP selecionado livre.
    fn map_block_app_except(&mut self) {
        let Some((exc_ip, appname)) = self.map_ip_sel() else {
            self.set_toast("selecione uma linha de IP para ser a exceção");
            return;
        };
        if apps::is_local_ip(&exc_ip) {
            self.set_toast("o IP de exceção é local — escolha um destino na internet");
            return;
        }
        let mut ips: Vec<String> = vec![];
        for row in self.map_full_tree() {
            if row.kind == map::Kind::Ip
                && row.app == appname
                && row.ip != exc_ip
                && !apps::is_local_ip(&row.ip)
                && !ips.contains(&row.ip)
            {
                ips.push(row.ip.clone());
            }
        }
        if ips.is_empty() {
            self.set_toast(format!(
                "'{appname}' só tem este IP — use 'b' para bloquear apenas ele"
            ));
            return;
        }
        self.popup = Some(Popup::Confirm(ConfirmAction::BlockAppExcept(
            ips, exc_ip, appname,
        )));
    }

    /// 'x' no mapa: alterna o destino selecionado entre neutro → whitelist →
    /// (via confirmação) desbloquear. Estilo toggle do Little Snitch.
    fn map_toggle(&mut self) {
        let Some((ip, _)) = self.map_ip_sel() else {
            self.set_toast("selecione uma linha de IP");
            return;
        };
        let status = self
            .map_rows
            .get(self.map_sel)
            .map(|r| r.status)
            .unwrap_or(map::MapStatus::Neutral);
        match status {
            map::MapStatus::Blocked => {
                // já bloqueado: perguntar antes de desbloquear (destrutivo)
                self.popup = Some(Popup::Confirm(ConfirmAction::DeleteEntry(ip)));
            }
            map::MapStatus::Allowed => {
                self.remove_exception(&ip);
                self.rebuild_map();
            }
            map::MapStatus::Neutral => {
                self.add_exception(&ip);
                self.rebuild_map();
            }
        }
    }

    /// 'K' no mapa: derruba as conexões vivas com o IP selecionado (pfctl -k).
    fn map_kill(&mut self) {
        let Some((ip, appname)) = self.map_ip_sel() else {
            self.set_toast("selecione uma linha de IP");
            return;
        };
        if apps::is_local_ip(&ip) {
            self.set_toast("IP local — não derrubo estados da sua própria rede");
            return;
        }
        if !self.pf_available() {
            self.set_toast("pfctl indisponível — rode com sudo");
            return;
        }
        self.popup = Some(Popup::Confirm(ConfirmAction::KillState(ip, appname)));
    }

    /// 'd' no mapa: resolve o nome do IP selecionado (mesmo fluxo da lista).
    fn map_resolve(&mut self) {
        let Some((ip, appname)) = self.map_ip_sel() else {
            self.set_toast("selecione uma linha de IP");
            return;
        };
        if let Some(cached) = self.ptrs.get(&ip).cloned() {
            self.ptr_detail_popup(&appname, &ip, &ip, cached);
            return;
        }
        if self.ptr_detail.is_some() {
            self.set_toast("já estou resolvendo um IP — aguarde 1 segundo");
            return;
        }
        let (tx, rx) = channel();
        let ip2 = ip.clone();
        std::thread::spawn(move || {
            let _ = tx.send(lookup::reverse_names(&ip2));
        });
        self.ptr_detail = Some((appname, ip.clone(), ip.clone(), rx));
        self.set_toast(format!("resolvendo o nome do IP {ip}..."));
    }

    /// 'k' na aba Apps: derruba as conexões JÁ ESTABELECIDAS com o IP selecionado
    /// (pfctl -k). O PF bloqueia sessões novas; o -k mata as que já estavam abertas.
    fn kill_state(&mut self) {
        let flat = self.flat_apps();
        if flat.is_empty() {
            self.set_toast("nenhuma conexão remota — pressione r para atualizar");
            return;
        }
        let idx = self.selected.min(flat.len() - 1);
        let conn = &flat[idx];
        let ip = match util::ip_from_endpoint(&conn.remote) {
            Some(ip) => ip,
            None => {
                self.set_toast("não consegui extrair o IP do endpoint");
                return;
            }
        };
        if apps::is_local_ip(&ip) {
            self.set_toast("IP local — não derrubo estados da sua própria rede");
            return;
        }
        if !self.pf_available() {
            self.set_toast("pfctl indisponível — rode com sudo");
            return;
        }
        let app = conn.app.clone();
        self.popup = Some(Popup::Confirm(ConfirmAction::KillState(ip, app)));
    }

    /// 'd' na aba Apps: descobre o nome (domínio/PTR) do IP do destino da conexão selecionada.
    fn resolve_app_conn(&mut self) {
        let flat = self.flat_apps();
        if flat.is_empty() {
            self.set_toast("nenhuma conexão remota — pressione r para atualizar");
            return;
        }
        let conn = flat[self.selected.min(flat.len() - 1)].clone();
        let ip = match util::ip_from_endpoint(&conn.remote) {
            Some(ip) => ip,
            None => {
                self.set_toast("não consegui extrair o IP do endpoint");
                return;
            }
        };
        // já resolvido em cache? abre o popup na hora
        if let Some(cached) = self.ptrs.get(&ip).cloned() {
            self.ptr_detail_popup(&conn.app, &conn.remote, &ip, cached);
            return;
        }
        if self.ptr_detail.is_some() {
            self.set_toast("já estou resolvendo um IP — aguarde 1 segundo");
            return;
        }
        let (tx, rx) = channel();
        let ip2 = ip.clone();
        std::thread::spawn(move || {
            let _ = tx.send(lookup::reverse_names(&ip2));
        });
        self.ptr_detail = Some((conn.app.clone(), conn.remote.clone(), ip.clone(), rx));
        self.set_toast(format!("resolvendo o nome do IP {ip}... (d)"));
    }

    /// Popup com o resultado da resolução (cache ou consulta 'd') — painel de
    /// IP com diálogo de comando embutido: digite bloquear/desbloquear/
    /// remover/exceção + Enter e executa, sem decorar tecla nenhuma.
    fn ptr_detail_popup(&mut self, app: &str, remote: &str, ip: &str, name: Option<String>) {
        let mut lines = vec![
            format!("App:        {app}"),
            format!("Destino:    {remote}"),
            format!("IP:         {ip}"),
        ];
        if let Some(p) = apps::port_of(remote) {
            lines.push(format!("Serviço:    {p} ({})", apps::service_name(p)));
        }
        let cc = self.country_of(ip);
        if !cc.is_empty() {
            lines.push(format!("País:       {cc} ({})", geo::country_name(&cc)));
        }
        match name {
            Some(n) => lines.push(format!("Nome (PTR): {n}")),
            None => lines.push(
                "Nome (PTR): sem registro reverso — o dono do IP não publicou nome (comum em CDN/VPS; não é erro)".into(),
            ),
        }
        // situação atual nas decisões do usuário (bloqueado? pendente? exceção?)
        match self.ip_state(ip) {
            IpState::Blocked => lines.push(format!(
                "Bloqueio:   VALANDO — na tabela do PF agora; conexões NOVAS caem ('k' derruba as abertas)"
            )),
            IpState::Pending => lines.push(format!(
                "Bloqueio:   pendente — salvo na blocklist, mas NÃO aplicado ('P' na aba 2 aplica)"
            )),
            IpState::Exception => lines.push("Bloqueio:   nunca — é exceção (whitelist pfpanel_allow)".into()),
            IpState::Neutral => lines.push("Bloqueio:   não — livre (nenhuma decisão sobre este IP)".into()),
        }
        self.popup_scroll = 0;
        self.popup = Some(Popup::IpInfo {
            text: lines.join("\n"),
            ip: ip.to_string(),
            app: app.to_string(),
            cmd: String::new(),
        });
    }

    /// Enter na aba Apps: popup com detalhes da conexão selecionada.
    fn show_conn_details(&mut self) {
        let flat = self.flat_apps();
        if flat.is_empty() {
            self.set_toast("nenhuma conexão remota — pressione r para atualizar");
            return;
        }
        let conn = flat[self.selected.min(flat.len() - 1)].clone();
        let rating = apps::classify(&conn.app, &conn.remote);
        let ip = util::ip_from_endpoint(&conn.remote).unwrap_or_else(|| conn.remote.clone());
        let port = apps::port_of(&conn.remote);
        // caminho do executável (ps -o comm=) — o "de onde vem" do app
        let path = apps::proc_paths().get(&conn.pid).cloned().unwrap_or_default();
        let mut lines = vec![
            format!("App:        {}", conn.app),
            format!("PID:        {}", conn.pid),
            format!("Destino:    {}", conn.remote),
            format!("Local:      {}", conn.local),
            format!("Estado:     {}", if conn.state.is_empty() { "—".into() } else { conn.state.clone() }),
            format!(
                "Serviço:    {}",
                match port {
                    Some(p) => format!("{p} ({})", apps::service_name(p)),
                    None => "—".into(),
                }
            ),
            format!("Avaliação:  {}", rating.label()),
            String::new(),
        ];
        if !path.is_empty() {
            lines.insert(2, format!("Caminho:    {path}"));
        }
        let cc = self.country_of(&ip);
        if !cc.is_empty() {
            lines.insert(7, format!("País:       {cc} ({})", geo::country_name(&cc)));
        }
        let why = match rating {
            apps::Rating::System => "daemon do macOS que fala com a rede por padrão (Apple)",
            apps::Rating::Local => "IP da própria máquina ou da sua rede — bloquear aqui pode quebrar a LAN",
            apps::Rating::Normal => "porta de destino de praxe (https/http/dns/push)",
            apps::Rating::Attention => "porta incomum para um app comum — vale conferir quem é antes de bloquear",
        };
        // situação nas decisões do usuário — tem prioridade sobre a heurística:
        // depois de apertar 'b', é ISTO que a conexão é, não "normal"
        match self.ip_state(&ip) {
            IpState::Blocked => lines.push(format!(
                "Bloqueio:   VALANDO — {ip} está na tabela do PF agora; conexões NOVAS caem ('k' derruba as abertas)"
            )),
            IpState::Pending => lines.push(format!(
                "Bloqueio:   pendente — {ip} salvo na blocklist, mas NÃO aplicado (TUI sem root? 'P' na aba 2 aplica)"
            )),
            IpState::Exception => lines.push(format!(
                "Bloqueio:   nunca — {ip} é exceção (whitelist pfpanel_allow)"
            )),
            IpState::Neutral => {}
        }
        lines.push(format!("Nota:       {why}"));
        // usa o cache de PTR se já foi resolvido; senão consulta direto (pode demorar 1-2s)
        let cached = self.ptrs.get(&ip).cloned();
        match cached {
            Some(Some(n)) => lines.push(format!("Nome (PTR): {n}")),
            Some(None) => lines.push("Nome (PTR): sem registro reverso — o dono do IP não publicou nome (comum, não é erro)".into()),
            None => match lookup::reverse_names(&ip) {
                Ok(names) if !names.is_empty() => {
                    lines.push(format!("Nome (PTR): {}", names.join(", ")))
                }
                _ => lines.push("Nome (PTR): sem registro reverso — o dono do IP não publicou nome (comum, não é erro)".into()),
            },
        }
        lines.push("Resolver de novo:  'd'".into());
        // painel com diálogo de comando: digitar a ação vale mais que decorar tecla
        self.popup_scroll = 0;
        self.popup = Some(Popup::IpInfo {
            text: lines.join("\n"),
            ip,
            app: conn.app.clone(),
            cmd: String::new(),
        });
    }

    // ---------- laudo whois ('w') ----------

    /// 'w' na aba 4 (DNS) ou na aba 3 (Apps): laudo completo do alvo —
    /// DNS + whois (dono do registro) + país. Roda em thread e abre popup.
    fn intel_start(&mut self, query: String) {
        let q = query.trim().to_string();
        if q.is_empty() {
            self.set_toast("digite um domínio ou IP antes do 'w' (ou rode Enter primeiro)");
            return;
        }
        if self.intel_job.is_some() {
            self.set_toast("já estou montando um laudo — aguarde 1 segundo (whois pode levar até 5s)");
            return;
        }
        let (tx, rx) = channel();
        let geo = self.geo.clone();
        let q2 = q.clone();
        std::thread::spawn(move || {
            let res = whois::deep_report(&q2, geo.as_deref());
            let _ = tx.send(res);
        });
        self.intel_job = Some((q.clone(), rx));
        self.popup_scroll = 0;
        self.set_toast(format!(
            "montando o LAUDO de '{q}' (DNS + whois + país)... pode levar até 5s"
        ));
    }

    /// Popup com o laudo: contexto LOCAL primeiro (está na blocklist? conexão
    /// ativa? whitelist?) + o relatório DNS/whois que veio da thread.
    fn intel_popup(&mut self, alvo: &str, mut lines: Vec<String>) {
        let mut laudo: Vec<String> = vec![format!("── SUA MÁQUINA AGORA ({alvo}) ────────────────────")];
        // na blocklist? (CIDR conta: alvo dentro de 8.8.8.0/24 salvo está coberto)
        let na_blocklist = matches!(self.ip_state(alvo), IpState::Blocked | IpState::Pending);
        laudo.push(format!(
            "Blocklist: {}",
            if na_blocklist {
                "SIM — este IP já está bloqueado (aba 2)"
            } else {
                "não — 'b' na aba 4/3 bloqueia, ou 'a' na aba 2 com o CIDR do laudo"
            }
        ));
        // exceção (whitelist)?
        if self.exceptions.iter().any(|e| e == alvo) {
            laudo.push("Whitelist: este IP está em pfpanel_allow — NUNCA será bloqueado".into());
        }
        // estados ativos?
        let n_estados = self.states.iter().filter(|s| s.contains(alvo)).count();
        laudo.push(format!(
            "Conexões ativas: {}",
            if n_estados > 0 {
                format!("{n_estados} estado(s) aberto(s) AGORA ('k' na aba 3 derruba; bloquear só vale para sessões novas)")
            } else {
                "nenhuma neste instante".to_string()
            }
        ));
        laudo.push(String::new());
        laudo.append(&mut lines);
        self.popup_scroll = 0;
        self.popup = Some(Popup::Msg(laudo.join("\n")));
    }

    // ---------- blocklist pública (item 9) ----------

    /// 'U' na aba Blocklist: baixa a lista pública (firehol_level1) em segundo
    /// plano; ao terminar abre um popup de PREVIEW (nada é aplicado sem Enter).
    fn update_blocklist_start(&mut self) {
        if self.update_job.is_some() {
            self.set_toast("download já em andamento — aguarde");
            return;
        }
        let (tx, rx) = channel();
        let url = BLOCKLIST_URL.to_string();
        std::thread::spawn(move || {
            let res = (|| {
                let out = util::run("curl", &["-sL", "-m", "60", &url])
                    .map_err(|e| format!("curl falhou: {e}"))?;
                let mut ips: Vec<String> = vec![];
                for line in out.lines() {
                    let l = line.trim();
                    if l.is_empty() || l.starts_with('#') || l.starts_with('/') {
                        continue;
                    }
                    let tok = l.split_whitespace().next().unwrap_or("");
                    // faixas reservadas ficam de FORA desde a coleta — a
                    // firehol_level1 traz algumas e bloqueá-las derruba a LAN
                    if util::is_ip_or_cidr(tok)
                        && !util::is_reserved(tok)
                        && !ips.contains(&tok.to_string())
                    {
                        ips.push(tok.to_string());
                    }
                }
                if ips.is_empty() {
                    return Err("a lista veio vazia (verifique a internet)".to_string());
                }
                Ok(("firehol_level1".to_string(), ips))
            })();
            let _ = tx.send(res);
        });
        self.update_job = Some(rx);
        self.set_toast("baixando blocklist pública (firehol_level1)... nada é aplicado sem sua confirmação");
    }

    // ---------- snapshot (item 4) ----------

    fn snapshot_export(&mut self) {
        match backup::export(&self.store) {
            Ok(path) => {
                self.popup = Some(Popup::Msg(format!(
                    "Snapshot criado em:\n{path}\n\nContém: pf.conf, anchor, blocklist, exceções,\nperfis e o estado atual da tabela.\n\n'Restaurar' (R) recupera o snapshot mais recente."
                )));
            }
            Err(e) => self.set_toast(format!("falha ao criar snapshot: {e}")),
        }
    }

    fn snapshot_restore(&mut self) {
        match backup::latest_snapshot() {
            Some(dir) => {
                let d = dir.display().to_string();
                self.popup = Some(Popup::Confirm(ConfirmAction::RestoreSnapshot(d)));
            }
            None => self.set_toast("nenhum snapshot encontrado — use 'S' para criar um"),
        }
    }

    // ---------- histórico (item 10) ----------

    fn export_history(&mut self) {
        match self.hist.export_csv() {
            Ok(path) => self.popup = Some(Popup::Msg(format!(
                "Histórico exportado para CSV:\n{path}\n\nColunas: quando, app, pid, ip, porta,\nestado, país, primeira_vez."
            ))),
            Err(e) => self.set_toast(format!("falha ao exportar CSV: {e}")),
        }
    }

    // ---------- teste de vazamento DNS (item 12) ----------

    /// 'L' na aba DNS: quem resolve o seu DNS e quem fala porta 53 agora.
    fn leak_test_popup(&mut self) {
        let mut lines = vec![
            "TESTE DE VAZAMENTO DNS — 3 checagens:".into(),
            String::new(),
            "1. Resolvedores configurados no sistema (scutil --dns):".into(),
        ];
        let resolvers = lookup::resolvers();
        if resolvers.is_empty() {
            lines.push("   (não consegui ler — sem permissão? scutil --dns falhou)".into());
        } else {
            for r in &resolvers {
                lines.push(format!("   {r}"));
            }
            lines.push("   Confira se são os que VOCÊ espera (roteador, NextDNS, etc.).".into());
            lines.push("   Resolvedor inesperado aqui = vazamento de consultas.".into());
        }
        lines.push(String::new());
        lines.push("2. Conexões na porta 53 AGORA (quem consulta DNS):".into());
        let mut falando = vec![];
        for a in &self.apps {
            for c in &a.conns {
                if apps::port_of(&c.remote) == Some(53) {
                    falando.push(format!("   {} → {} ({})", a.name, c.remote, c.state));
                }
            }
        }
        if falando.is_empty() {
            lines.push("   (nenhuma consulta neste instante — normal, DNS é intermitente)".into());
        } else {
            lines.extend(falando.into_iter().take(8));
        }
        lines.push(String::new());
        lines.push("3. Bloqueio: PF bloqueia CONEXÕES, não consultas DNS.".into());
        lines.push("   Um domínio bloqueado ainda 'resolve' (devolve IP); a conexão".into());
        lines.push("   para esse IP que falha. Para bloquear a resolução, use um".into());
        lines.push("   resolvedor com filtro (NextDNS/Pi-hole) junto com o pf-tui.".into());
        lines.push(String::new());
        lines.push("F2 abre o glossário da aba DNS com mais detalhes.".into());
        self.popup = Some(Popup::Msg(lines.join("\n")));
    }

    fn block_from_dns(&mut self) {
        let line = match self.dns_results.get(self.selected) {
            Some(l) => l.clone(),
            None => return,
        };
        let ip = line
            .split_whitespace()
            .find(|t| t.parse::<IpAddr>().is_ok())
            .map(|s| s.to_string());
        match ip {
            Some(ip) => {
                let origin = if self.dns_last_query.is_empty() {
                    "dns".to_string()
                } else {
                    format!("dns:{}", self.dns_last_query)
                };
                self.add_entry(ip, origin, None);
            }
            None => self.set_toast("selecione uma linha que contenha um IP"),
        }
    }

    fn dns_start(&mut self) {
        let q = self.dns_input.trim().to_string();
        if q.is_empty() {
            self.set_toast("digite um domínio ou IP");
            return;
        }
        let (tx, rx) = channel();
        self.dns_busy = true;
        self.dns_results.clear();
        self.selected = 0;
        self.dns_last_query = q.clone();
        std::thread::spawn(move || {
            let _ = tx.send(lookup::resolve(&q));
        });
        self.dns_job = Some(rx);
    }
}

/// Guarda uma amostra para os gráficos (sparkline), limitado a 100 pontos.
fn push_sample(v: &mut Vec<u64>, val: u64) {
    if v.len() >= 100 {
        v.remove(0);
    }
    v.push(val);
}

/// Loop principal do TUI.
pub fn run_app(
    terminal: &mut Terminal<CrosstermBackend<std::io::Stdout>>,
    store_path: Option<&str>,
) -> Result<()> {
    let mut app = App::new(store_path);
    if !app.pf_available() {
        // Aviso inicial — não impede o uso (blocklist/funciona em modo demo)
        app.set_toast("pfctl indisponível — rode com sudo para controle completo");
    }
    while !app.should_quit {
        terminal.draw(|f| ui::draw(f, &mut app))?;
        if crossterm::event::poll(Duration::from_millis(150))? {
            if let crossterm::event::Event::Key(k) = crossterm::event::read()? {
                app.on_key(k);
            }
        }
        app.on_tick();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Serializa os testes que mexem em App::new (HOME é variável de ambiente
    /// global — sem isso, dois testes em paralelo pisam o exceptions.json um
    /// do outro).
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Constrói o App com um store temporário isolado (1 entrada pendente:
    /// na tabela não está, no arquivo sim) para testar ip_state.
    fn app_de_teste(nome: &str) -> App {
        let dir = std::env::temp_dir().join(format!("pf-tui-test-{}-{nome}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // HOME isolado por teste: exceptions.json de um teste não vaza pro outro
        std::env::set_var("HOME", dir.as_os_str());
        let path = dir.join("blocklist.json");
        std::fs::write(
            &path,
            r#"[{"addr":"9.9.9.9","origin":"manual","domain":null,"added_at":"2026-12-06 00:00","comment":""}]"#,
        )
        .unwrap();
        App::new(Some(path.to_str().unwrap()))
    }

    #[test]
    fn ip_state_prioridade_excecao_bloqueado_pendente() {
        let _g = LOCK.lock().unwrap();
        let mut app = app_de_teste("prioridade");
        app.members.insert("1.2.3.4".into());
        app.members.insert("8.8.8.0/24".into());
        app.exceptions.push("5.6.7.8".into());

        assert_eq!(app.ip_state("1.2.3.4"), IpState::Blocked); // exato na tabela
        assert_eq!(app.ip_state("8.8.8.8"), IpState::Blocked); // dentro do CIDR
        assert_eq!(app.ip_state("9.9.9.9"), IpState::Pending); // salvo, não aplicado
        assert_eq!(app.ip_state("5.6.7.8"), IpState::Exception); // whitelist
        assert_eq!(app.ip_state("200.1.2.3"), IpState::Neutral); // sem decisão
        assert!(app.ip_blocked("8.8.8.8"));
        assert!(!app.ip_blocked("9.9.9.9"));

        // exceção vence bloqueio (mesmo IP nas duas tabelas)
        app.members.insert("5.6.7.8".into());
        assert_eq!(app.ip_state("5.6.7.8"), IpState::Exception);

        // rótulos para a coluna Avaliação
        assert_eq!(IpState::Blocked.label(), "bloqueado");
        assert_eq!(IpState::Pending.label(), "pendente");
        assert_eq!(IpState::Exception.label(), "exceção");
        assert_eq!(IpState::Neutral.label(), "");
    }

    #[test]
    fn ip_state_ignora_entrada_invalida() {
        let _g = LOCK.lock().unwrap();
        let mut app = app_de_teste("lixo");
        app.members.insert("não-é-ip".into()); // lixo na tabela não derruba nada
        assert_eq!(app.ip_state("8.8.8.8"), IpState::Neutral);
        // CIDR da família errada não casa
        app.members.insert("2001:db8::/32".into());
        assert_eq!(app.ip_state("8.8.8.8"), IpState::Neutral);
    }

    #[test]
    fn dialogo_por_prefixo_e_sem_acento() {
        // palavra completa, prefixo e caixa alta
        assert_eq!(match_command("bloquear"), Some("bloquear"));
        assert_eq!(match_command("BLOQUEAR"), Some("bloquear"));
        assert_eq!(match_command("b"), Some("bloquear"));
        assert_eq!(match_command("des"), Some("desbloquear"));
        assert_eq!(match_command("desbloquear"), Some("desbloquear"));
        assert_eq!(match_command("r"), Some("remover"));
        assert_eq!(match_command("remover"), Some("remover"));
        // acento opcional: com e sem
        assert_eq!(match_command("exceção"), Some("exceção"));
        assert_eq!(match_command("excecao"), Some("exceção"));
        assert_eq!(match_command("e"), Some("exceção"));
        // vazio / desconhecido
        assert_eq!(match_command(""), None);
        assert_eq!(match_command("   "), None);
        assert_eq!(match_command("zzz"), None);
        // dica ao vivo da barra de comando
        assert!(command_hint("des").starts_with("→ desbloquear"));
        assert!(command_hint("zzz").contains("não conheço"));
        assert!(command_hint("").is_empty());
    }

    #[test]
    fn dialogo_bloqueia_desbloqueia_remove_excecao() {
        let _g = LOCK.lock().unwrap();
        let mut app = app_de_teste("dialogo");
        // bloquear: entra na store (pfctl indisponível no sandbox → pendente)
        assert!(app.run_ip_command("200.1.2.3", "TestApp", "bloquear"));
        assert!(app.store.contains("200.1.2.3"));
        assert_eq!(app.ip_state("200.1.2.3"), IpState::Pending);
        // desbloquear reconhece e explica (não estava na tabela aqui)
        assert!(app.run_ip_command("200.1.2.3", "TestApp", "desbloquear"));
        // remover: apaga da store de vez
        assert!(app.run_ip_command("200.1.2.3", "TestApp", "remover"));
        assert!(!app.store.contains("200.1.2.3"));
        // comando desconhecido NÃO fecha o diálogo
        assert!(!app.run_ip_command("200.1.2.3", "TestApp", "lixo"));
        // exceção: entra na whitelist e sai da blocklist
        assert!(app.run_ip_command("200.1.2.3", "TestApp", "exceção"));
        assert!(app.exceptions.contains(&"200.1.2.3".to_string()));
        assert!(!app.store.contains("200.1.2.3"));
        assert_eq!(app.ip_state("200.1.2.3"), IpState::Exception);
        // bloquear IP local é recusado (comando válido, nada muda)
        assert!(app.run_ip_command("192.168.0.1", "TestApp", "bloquear"));
        assert!(!app.store.contains("192.168.0.1"));
    }

    #[test]
    fn busca_do_mapa_captura_teclas_que_sao_comandos() {
        let _g = LOCK.lock().unwrap();
        let mut app = app_de_teste("busca-mapa");
        app.tab = Tab::Apps;
        app.enter_map();
        // abre a busca '/'
        app.on_key(KeyEvent::new(KeyCode::Char('/'), KeyModifiers::NONE));
        assert!(app.map_filtering);

        // digitar "mullvad": cada letra vira texto, NÃO dispara comando
        // ('m' pulava para Logs e 'q' fechava o app antes da correção)
        for c in "mullvad".chars() {
            app.on_key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE));
        }
        assert_eq!(app.map_search, "mullvad");
        assert_eq!(app.tab, Tab::Apps); // 'm' não foi para Logs
        assert!(!app.should_quit); // 'q' não fechou o app
        assert!(app.popup.is_none()); // 'i'/'?' não abriram popup

        // 'v' não muda a velocidade do refresh no meio da digitação
        let secs = app.refresh_secs;
        app.on_key(KeyEvent::new(KeyCode::Char('v'), KeyModifiers::NONE));
        assert_eq!(app.map_search, "mullvadv");
        assert_eq!(app.refresh_secs, secs);

        // Tab também não troca de aba com a busca aberta
        app.on_key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
        assert_eq!(app.tab, Tab::Apps);
        assert!(app.map_filtering);

        // dígitos 1-7 viram texto, não trocam de aba
        app.on_key(KeyEvent::new(KeyCode::Char('3'), KeyModifiers::NONE));
        assert_eq!(app.map_search, "mullvadv3");
        assert_eq!(app.tab, Tab::Apps);

        // Ctrl-C continua funcionando mesmo com a busca aberta
        app.on_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL));
        assert!(app.should_quit);

        // fora da busca: 'q' sai, Esc sai do mapa e devolve os globais
        let mut app2 = app_de_teste("busca-mapa-2");
        app2.tab = Tab::Apps;
        app2.enter_map();
        app2.on_key(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE));
        assert!(app2.should_quit);
        app2.should_quit = false;
        app2.on_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
        assert!(!app2.apps_map);
        app2.on_key(KeyEvent::new(KeyCode::Char('m'), KeyModifiers::NONE));
        assert_eq!(app2.tab, Tab::Logs); // fora do mapa, 'm' volta a funcionar
    }
}
