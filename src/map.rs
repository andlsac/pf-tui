// pf-tui — Mapa de conexões (visão estilo Little Snitch)
//
// A lista da aba Apps mostra o AGORA (snapshot lsof). O mapa agrega o AGORA
// + o histórico persistente (history.jsonl) numa árvore navegável:
//
//     App  ›  domínio (agrupado pelo nome reverso)  ›  IP individual
//
// Cada nó mostra uma barra proporcional ao número de conexões observadas,
// o status do IP (✕ bloqueado · ✓ na whitelist · — neutro) e um marcador ●
// para conexão ativa NESTE momento. É a resposta de "QUEM esse app acessou,
// com que frequência e o que eu já decidi sobre cada destino".
//
// Limites honestos vs Little Snitch: a contagem é por CONEXÃO observada
// (polling de lsof + histórico), não por pacote/byte; e o agrupamento por
// domínio depende de PTR (IP sem registro reverso cai em "(sem nome)").
use crate::apps::AppRow;
use crate::history::HistRow;
use std::collections::{BTreeSet, HashMap, HashSet};

/// Comprimento máximo das barras de atividade (em blocos █).
pub const BAR_MAX: usize = 14;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum MapStatus {
    /// IP está na tabela <pfpanel_block>
    Blocked,
    /// IP está na whitelist <pfpanel_allow>
    Allowed,
    /// nenhuma decisão tomada
    Neutral,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Kind {
    App,
    Domain,
    Ip,
}

#[derive(Clone, Debug)]
pub struct MapRow {
    pub kind: Kind,
    pub depth: usize,
    pub label: String,
    pub meta: String,
    /// largura da barra de atividade (0..=BAR_MAX)
    pub bar: usize,
    /// conexão ativa agora (nesta exata amostra do lsof)
    pub live: bool,
    /// só faz sentido para Kind::Ip
    pub status: MapStatus,
    pub app: String,
    /// só para Kind::Ip
    pub ip: String,
    /// chave de colapso (Enter abre/fecha)
    pub key: String,
    pub has_children: bool,
    pub collapsed: bool,
}

/// Encurta um caminho de executável para caber numa linha: mantém o final
/// (o que identifica o binário) e, se couber, o nome do .app.
fn resumo_caminho(p: &str) -> String {
    const MAX: usize = 56;
    let chars: Vec<char> = p.chars().collect();
    if chars.len() <= MAX {
        return p.to_string();
    }
    let tail: String = chars[chars.len() - MAX..].iter().collect();
    format!("…{tail}")
}

impl MapRow {
    /// True se a linha casa com a busca (app, IP, domínio/nome, país,
    /// porta/serviço — tudo que está visível na linha). Case-insensitive.
    pub fn matches(&self, q: &str) -> bool {
        let hay = format!("{} {} {} {}", self.label, self.meta, self.app, self.ip).to_lowercase();
        hay.contains(q)
    }
}

#[derive(Default, Clone)]
struct Acc {
    ports: BTreeSet<u16>,
    count: usize,
    last: String,
    country: String,
    host: Option<String>,
    live: bool,
}

/// Últimas duas etiquetas de um hostname — "www.apple.com" → "apple.com".
/// Serve para agrupar os vários hosts de um mesmo serviço (LS faz igual).
pub fn registrable(name: &str) -> String {
    let n = name.trim().trim_end_matches('.');
    let labels: Vec<&str> = n.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() <= 2 {
        return n.to_string();
    }
    labels[labels.len() - 2..].join(".")
}

fn first_host(ptr: &Option<String>) -> Option<String> {
    ptr.as_ref()
        .and_then(|s| s.split(',').next())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn bump(acc: &mut Acc, port: Option<u16>, ts: &str, country: &str, host: Option<String>, live: bool) {
    if let Some(p) = port {
        acc.ports.insert(p);
    }
    acc.count += 1;
    if ts > acc.last.as_str() {
        acc.last = ts.to_string();
    }
    if acc.country.is_empty() {
        acc.country = country.to_string();
    }
    if acc.host.is_none() {
        acc.host = host;
    }
    acc.live |= live;
}

/// Constrói as linhas achatadas da árvore. Por padrão **toda a árvore vem
/// FECHADA**: cada app aparece como uma linha-resumo e `Enter` abre. Um app
/// só é exibido aberto se a chave `a:{app}` estiver em `app_expanded` (ou se
/// `show_all` = busca ativa, que abre tudo para filtrar). Domínios vêm abertos
/// dentro do app aberto; `dom_collapsed` fecha um domínio específico.
/// `apps` = snapshot atual do lsof (marcados como "live"); `hist` = histórico
/// persistente; `ptrs` = cache de nomes reversos; `blocked`/`allowed` = tabelas.
pub fn build(
    apps: &[AppRow],
    hist: &[HistRow],
    ptrs: &HashMap<String, Option<String>>,
    blocked: &HashSet<String>,
    allowed: &HashSet<String>,
    country_of: &dyn Fn(&str) -> String,
    app_expanded: &HashSet<String>,
    dom_collapsed: &HashSet<String>,
    show_all: bool,
) -> Vec<MapRow> {
    // 1. agrega (app → ip → dados)
    let mut agg: HashMap<String, HashMap<String, Acc>> = HashMap::new();
    for r in hist {
        if r.ip.is_empty() {
            continue;
        }
        let host = first_host(ptrs.get(&r.ip).unwrap_or(&None));
        bump(
            agg.entry(r.app.clone()).or_default().entry(r.ip.clone()).or_default(),
            (r.port != 0).then_some(r.port),
            &r.ts,
            &r.country,
            host,
            false,
        );
    }
    for a in apps {
        for c in &a.conns {
            let Some(ip) = crate::util::ip_from_endpoint(&c.remote) else {
                continue;
            };
            let host = first_host(ptrs.get(&ip).unwrap_or(&None));
            bump(
                agg.entry(a.name.clone()).or_default().entry(ip.clone()).or_default(),
                crate::apps::port_of(&c.remote),
                "9999-12-31 23:59:59", // conexão viva é sempre a mais recente
                "",
                host,
                true,
            );
        }
    }

    // 2. agrupa por domínio (app → domínio → ips); guarda o caminho do executável
    let mut paths: HashMap<String, String> = HashMap::new();
    for a in apps {
        if !a.path.is_empty() {
            paths.entry(a.name.clone()).or_insert_with(|| a.path.clone());
        }
    }
    let mut grouped: Vec<(String, Vec<(String, Vec<(String, Acc)>)>)> = vec![];
    for (app, ips) in agg {
        let mut doms: HashMap<String, Vec<(String, Acc)>> = HashMap::new();
        let mut order: Vec<String> = vec![];
        for (ip, acc) in ips {
            let domain = acc
                .host
                .as_deref()
                .map(registrable)
                .unwrap_or_else(|| "(sem nome)".to_string());
            if !doms.contains_key(&domain) {
                order.push(domain.clone());
            }
            doms.entry(domain).or_default().push((ip, acc));
        }
        let mut dests: Vec<(String, Vec<(String, Acc)>)> = order
            .into_iter()
            .filter_map(|d| doms.remove(&d).map(|v| (d, v)))
            .collect();
        for d in &mut dests {
            d.1.sort_by(|a, b| b.1.count.cmp(&a.1.count).then(a.0.cmp(&b.0)));
        }
        dests.sort_by(|a, b| {
            let ca: usize = a.1.iter().map(|(_, x)| x.count).sum();
            let cb: usize = b.1.iter().map(|(_, x)| x.count).sum();
            cb.cmp(&ca).then(a.0.cmp(&b.0))
        });
        grouped.push((app, dests));
    }
    grouped.sort_by(|a, b| {
        let ca: usize = a.1.iter().map(|(_, v)| v.iter().map(|(_, x)| x.count).sum::<usize>()).sum();
        let cb: usize = b.1.iter().map(|(_, v)| v.iter().map(|(_, x)| x.count).sum::<usize>()).sum();
        cb.cmp(&ca).then(a.0.cmp(&b.0))
    });

    // 3. barra: maior contagem de app define a escala
    let max = grouped
        .iter()
        .map(|(_, ds)| ds.iter().map(|(_, v)| v.iter().map(|(_, x)| x.count).sum::<usize>()).sum::<usize>())
        .max()
        .unwrap_or(1)
        .max(1);
    let bar = |count: usize| -> usize { ((count * BAR_MAX + max / 2) / max).clamp(1, BAR_MAX) };

    // 4. achata respeitando os nós fechados (árvore vem fechada por padrão)
    let mut out: Vec<MapRow> = vec![];
    let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    for (app, dests) in &grouped {
        let app_count: usize = dests.iter().map(|(_, v)| v.iter().map(|(_, x)| x.count).sum::<usize>()).sum();
        let app_live: usize = dests.iter().map(|(_, v)| v.iter().filter(|(_, x)| x.live).count()).sum();
        let mut ccs: Vec<String> = vec![];
        for (_, v) in dests {
            for (ip, x) in v {
                let cc = if x.country.is_empty() { country_of(ip) } else { x.country.clone() };
                if !cc.is_empty() && !ccs.contains(&cc) {
                    ccs.push(cc);
                }
            }
        }
        ccs.truncate(6);
        let akey = format!("a:{app}");
        let a_collapsed = !show_all && !app_expanded.contains(&akey);
        // resumo do app (a descrição que aparece na linha fechada):
        // conexões · destinos · ao vivo · países · caminho do executável
        let mut meta = format!("{app_count} conexões · {} destino(s)", dests.len());
        if app_live > 0 {
            meta.push_str(&format!(" · {app_live} ao vivo"));
        }
        if !ccs.is_empty() {
            meta.push_str(&format!(" · {}", ccs.join(",")));
        }
        let path = paths
            .get(app)
            .filter(|p| !p.is_empty())
            .map(|p| resumo_caminho(p))
            .unwrap_or_default();
        if !path.is_empty() {
            meta.push_str(&format!(" · {path}"));
        }
        out.push(MapRow {
            kind: Kind::App,
            depth: 0,
            label: app.clone(),
            meta,
            bar: bar(app_count),
            live: app_live > 0,
            status: MapStatus::Neutral,
            app: app.clone(),
            ip: String::new(),
            key: akey,
            has_children: true,
            collapsed: a_collapsed,
        });
        if a_collapsed {
            continue;
        }
        for (domain, ips) in dests {
            let d_count: usize = ips.iter().map(|(_, x)| x.count).sum();
            let d_live = ips.iter().any(|(_, x)| x.live);
            let dkey = format!("d:{app}|{domain}");
            let d_collapsed = !show_all && dom_collapsed.contains(&dkey);
            out.push(MapRow {
                kind: Kind::Domain,
                depth: 1,
                label: domain.clone(),
                meta: format!("{d_count} conexões · {} IP(s)", ips.len()),
                bar: bar(d_count),
                live: d_live,
                status: MapStatus::Neutral,
                app: app.clone(),
                ip: String::new(),
                key: dkey,
                has_children: true,
                collapsed: d_collapsed,
            });
            if d_collapsed {
                continue;
            }
            for (ip, acc) in ips {
                // CIDR conta: 8.8.8.0/24 na tabela marca a linha do 8.8.8.8
                let status = if crate::util::set_covers(blocked, ip) {
                    MapStatus::Blocked
                } else if crate::util::set_covers(allowed, ip) {
                    MapStatus::Allowed
                } else {
                    MapStatus::Neutral
                };
                let mut ports: Vec<String> = acc.ports.iter().map(|p| p.to_string()).collect();
                ports.truncate(4);
                let last = if acc.live { now.clone() } else { acc.last.clone() };
                let label = match &acc.host {
                    Some(h) if *h != *ip => format!("{ip} ({h})"),
                    _ => ip.clone(),
                };
                let cc = if acc.country.is_empty() { country_of(ip) } else { acc.country.clone() };
                // porta(s) + serviço conhecido da porta principal
                let svc = acc
                    .ports
                    .iter()
                    .next()
                    .map(|p| crate::apps::service_name(*p))
                    .unwrap_or("?");
                let portas = if ports.len() == 1 && svc != "?" {
                    format!(":{} ({svc})", ports[0])
                } else {
                    format!(":{}", ports.join(","))
                };
                let mut meta = format!("{portas} · última {}", last.get(11..16).unwrap_or(&last));
                if !cc.is_empty() {
                    meta.push_str(&format!(" · {cc}"));
                }
                out.push(MapRow {
                    kind: Kind::Ip,
                    depth: 2,
                    label,
                    meta,
                    bar: bar(acc.count),
                    live: acc.live,
                    status,
                    app: app.clone(),
                    ip: ip.clone(),
                    key: format!("i:{app}|{ip}"),
                    has_children: false,
                    collapsed: false,
                });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dominio_registravel() {
        assert_eq!(registrable("www.apple.com"), "apple.com");
        assert_eq!(registrable("api.open-meteo.com"), "open-meteo.com");
        assert_eq!(registrable("a.b.c.d.example.co.uk"), "co.uk"); // simples: 2 últimas
        assert_eq!(registrable("localhost"), "localhost");
        assert_eq!(registrable("foo.bar."), "foo.bar");
    }

    fn approw(app: &str, remote: &str) -> AppRow {
        AppRow {
            name: app.into(),
            pid: "1".into(),
            conns: vec![crate::apps::Conn {
                remote: remote.into(),
                local: "x".into(),
                state: "ESTABLISHED".into(),
            }],
            path: String::new(),
        }
    }

    #[test]
    fn agrega_live_sem_historico() {
        let apps = vec![approw("curl", "17.253.144.10:443")];
        let rows = build(&apps, &[], &HashMap::new(), &HashSet::new(), &HashSet::new(), &|_| "".into(), &HashSet::new(), &HashSet::new(), true);
        assert_eq!(rows.len(), 3); // app → (sem nome) → ip
        assert_eq!(rows[0].kind, Kind::App);
        assert_eq!(rows[0].label, "curl");
        assert!(rows[0].live);
        assert_eq!(rows[1].kind, Kind::Domain);
        assert_eq!(rows[1].label, "(sem nome)");
        assert_eq!(rows[2].kind, Kind::Ip);
        assert_eq!(rows[2].ip, "17.253.144.10");
        assert_eq!(rows[2].status, MapStatus::Neutral);
        assert!(rows[2].live);
    }

    #[test]
    fn agrupa_por_ptr_e_marca_bloqueados() {
        let mut ptrs = HashMap::new();
        ptrs.insert("17.253.144.10".to_string(), Some("www.apple.com".to_string()));
        let apps = vec![approw("curl", "17.253.144.10:443")];
        let mut blocked = HashSet::new();
        blocked.insert("17.253.144.10".to_string());
        let rows = build(&apps, &[], &ptrs, &blocked, &HashSet::new(), &|_| "".into(), &HashSet::new(), &HashSet::new(), true);
        assert_eq!(rows[1].label, "apple.com");
        assert_eq!(rows[2].label, "17.253.144.10 (www.apple.com)");
        assert_eq!(rows[2].status, MapStatus::Blocked);
    }

    #[test]
    fn historico_vira_base_do_mapa() {
        let hist = vec![HistRow {
            ts: "2026-12-01 10:00:00".into(),
            app: "droppy".into(),
            pid: "9".into(),
            ip: "1.2.3.4".into(),
            port: 443,
            state: "ESTABLISHED".into(),
            country: "DE".into(),
            first: true,
        }];
        let rows = build(&[], &hist, &HashMap::new(), &HashSet::new(), &HashSet::new(), &|_| "".into(), &HashSet::new(), &HashSet::new(), true);
        assert_eq!(rows.len(), 3);
        assert!(!rows[0].live);
        assert_eq!(rows[2].meta, ":443 (https) · última 10:00 · DE");
    }

    #[test]
    fn arvore_vem_fechada_e_enter_abre() {
        let hist = vec![HistRow {
            ts: "2026-12-01 10:00:00".into(),
            app: "droppy".into(),
            pid: "9".into(),
            ip: "1.2.3.4".into(),
            port: 443,
            state: "".into(),
            country: "".into(),
            first: false,
        }];
        // sem nenhum app expandido: só a linha-resumo do app aparece
        let rows = build(
            &[],
            &hist,
            &HashMap::new(),
            &HashSet::new(),
            &HashSet::new(),
            &|_| "".into(),
            &HashSet::new(),
            &HashSet::new(),
            false,
        );
        assert_eq!(rows.len(), 1);
        assert!(rows[0].collapsed);
        assert!(rows[0].meta.contains("1 conexões"));
        // com o app expandido: app → domínio → ip
        let mut aberto = HashSet::new();
        aberto.insert("a:droppy".to_string());
        let rows = build(
            &[],
            &hist,
            &HashMap::new(),
            &HashSet::new(),
            &HashSet::new(),
            &|_| "".into(),
            &aberto,
            &HashSet::new(),
            false,
        );
        assert_eq!(rows.len(), 3);
        assert!(!rows[0].collapsed);
    }

    #[test]
    fn busca_abre_tudo() {
        let hist = vec![HistRow {
            ts: "2026-12-01 10:00:00".into(),
            app: "droppy".into(),
            pid: "9".into(),
            ip: "1.2.3.4".into(),
            port: 443,
            state: "".into(),
            country: "".into(),
            first: false,
        }];
        // show_all (busca ativa) ignora o fechamento e mostra a árvore inteira
        let rows = build(
            &[],
            &hist,
            &HashMap::new(),
            &HashSet::new(),
            &HashSet::new(),
            &|_| "".into(),
            &HashSet::new(),
            &HashSet::new(),
            true,
        );
        assert_eq!(rows.len(), 3);
        // o nó IP casa com o IP buscado; o nó App (resumo) não contém o IP —
        // ele é mantido no filtro pela hierarquia (ver rebuild_map em app.rs)
        assert!(rows[2].matches("1.2.3.4"));
        assert!(rows[2].matches("443"));
        assert!(!rows[0].matches("zzz"));
    }

    #[test]
    fn colapso_de_dominio_persiste() {
        let hist = vec![HistRow {
            ts: "2026-12-01 10:00:00".into(),
            app: "droppy".into(),
            pid: "9".into(),
            ip: "1.2.3.4".into(),
            port: 443,
            state: "".into(),
            country: "".into(),
            first: false,
        }];
        let mut aberto = HashSet::new();
        aberto.insert("a:droppy".to_string());
        let mut doms_fechados = HashSet::new();
        doms_fechados.insert("d:droppy|(sem nome)".to_string());
        let rows = build(
            &[],
            &hist,
            &HashMap::new(),
            &HashSet::new(),
            &HashSet::new(),
            &|_| "".into(),
            &aberto,
            &doms_fechados,
            false,
        );
        assert_eq!(rows.len(), 2); // app + domínio fechado
        assert!(rows[1].collapsed);
    }

    #[test]
    fn whitelist_vence_neutro() {
        let hist = vec![HistRow {
            ts: "2026-12-01 10:00:00".into(),
            app: "a".into(),
            pid: "1".into(),
            ip: "5.6.7.8".into(),
            port: 80,
            state: "".into(),
            country: "".into(),
            first: false,
        }];
        let mut allowed = HashSet::new();
        allowed.insert("5.6.7.8".to_string());
        let rows = build(&[], &hist, &HashMap::new(), &HashSet::new(), &allowed, &|_| "".into(), &HashSet::new(), &HashSet::new(), true);
        assert_eq!(rows[2].status, MapStatus::Allowed);
    }

    #[test]
    fn cidr_na_tabela_marca_o_ip_da_conexao() {
        let hist = vec![HistRow {
            ts: "2026-12-01 10:00:00".into(),
            app: "a".into(),
            pid: "1".into(),
            ip: "8.8.8.8".into(),
            port: 443,
            state: "".into(),
            country: "".into(),
            first: false,
        }];
        // a tabela tem o CIDR, a conexão fala com um IP dentro dele
        let mut blocked = HashSet::new();
        blocked.insert("8.8.8.0/24".to_string());
        let rows = build(&[], &hist, &HashMap::new(), &blocked, &HashSet::new(), &|_| "".into(), &HashSet::new(), &HashSet::new(), true);
        assert_eq!(rows[2].status, MapStatus::Blocked);
        // CIDR que NÃO contém o IP segue neutro
        let mut blocked = HashSet::new();
        blocked.insert("1.2.3.0/24".to_string());
        let rows = build(&[], &hist, &HashMap::new(), &blocked, &HashSet::new(), &|_| "".into(), &HashSet::new(), &HashSet::new(), true);
        assert_eq!(rows[2].status, MapStatus::Neutral);
    }
}
