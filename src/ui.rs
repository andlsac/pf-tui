// pf-tui — renderização (ratatui)
use crate::app::{self, App, ConfirmAction, InputKind, Popup, Tab};
use crate::apps;
use crate::boot;
use crate::util;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{
    BarChart, Block, Borders, Cell, Clear, Padding, Paragraph, Row, Sparkline, Table, TableState,
    Tabs, Wrap,
};
use ratatui::Frame;

const GRAY: Color = Color::DarkGray;
const SELECTED_BG: Color = Color::DarkGray;

fn sel_style() -> Style {
    Style::default().bg(SELECTED_BG).add_modifier(Modifier::BOLD)
}

fn kv(k: &str, v: &str, c: Color) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("{k:<18}"), Style::default().fg(GRAY)),
        Span::styled(v.to_string(), Style::default().fg(c)),
    ])
}

/// Linha “campo   valor  ← explicação” para o dashboard.
fn kv_desc(k: &str, v: &str, c: Color, desc: &str) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("{k:<18}"), Style::default().fg(GRAY)),
        Span::styled(v.to_string(), Style::default().fg(c).add_modifier(Modifier::BOLD)),
        Span::styled(format!("  ← {desc}"), Style::default().fg(GRAY)),
    ])
}

pub fn draw(f: &mut Frame, app: &mut App) {
    let chunks = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(3),
        Constraint::Length(1),
        Constraint::Min(0),
        Constraint::Length(1),
    ])
    .split(f.area());

    draw_header(f, app, chunks[0]);
    draw_tabs(f, app, chunks[1]);
    draw_desc(f, app, chunks[2]);
    match app.tab {
        Tab::Dashboard => draw_dashboard(f, app, chunks[3]),
        Tab::Blocklist => draw_blocklist(f, app, chunks[3]),
        Tab::Apps => draw_apps(f, app, chunks[3]),
        Tab::Dns => draw_dns(f, app, chunks[3]),
        Tab::Logs => draw_logs(f, app, chunks[3]),
        Tab::Rules => draw_rules(f, app, chunks[3]),
        Tab::Lulu => draw_lulu(f, app, chunks[3]),
    }
    draw_footer(f, app, chunks[4]);
    if app.popup.is_some() {
        draw_popup(f, app);
    }
}

/// Barra “o que é esta aba”, logo abaixo das abas.
fn draw_desc(f: &mut Frame, app: &App, area: Rect) {
    f.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(" o que é esta aba: ", Style::default().fg(GRAY)),
            Span::styled(
                app.tab.desc().to_string(),
                Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
            ),
            Span::styled("   (?: help · i/F2: glossário)", Style::default().fg(GRAY)),
        ]))
        .style(Style::default().bg(SELECTED_BG)),
        area,
    );
}

fn draw_header(f: &mut Frame, app: &App, area: Rect) {
    let sep = Span::styled(" │ ", Style::default().fg(GRAY));
    let title = Span::styled(
        format!(" pf-tui v{} ", app::VERSION),
        Style::default().fg(Color::Black).bg(Color::Cyan).add_modifier(Modifier::BOLD),
    );
    let (pf_span, state_span) = match &app.pf.error {
        Some(_) => (
            Span::styled("PF: erro", Style::default().fg(Color::Yellow)),
            Span::styled("Estados: ?", Style::default().fg(GRAY)),
        ),
        None => {
            let c = if app.pf.enabled { Color::Green } else { Color::Red };
            (
                Span::styled(
                    format!("PF: {}", if app.pf.enabled { "ativo" } else { "inativo" }),
                    Style::default().fg(c).add_modifier(Modifier::BOLD),
                ),
                Span::styled(format!("Estados: {}", app.pf.total_states), Style::default().fg(Color::Gray)),
            )
        }
    };
    let anchor_span = Span::styled(
        format!(
            "Anchor: {}",
            if app.anchor_installed { "instalado" } else { "não instalado" }
        ),
        Style::default().fg(if app.anchor_installed { Color::Cyan } else { Color::Yellow }),
    );
    let bl_span = Span::styled(
        format!(
            "Blocklist: {} salvos / {} ativos",
            app.store.entries.len(),
            app.members.len()
        ),
        Style::default().fg(Color::Gray),
    );
    let geo_span = Span::styled(
        format!("País: {}", if app.geo.is_some() { "ok" } else { "n/d" }),
        Style::default().fg(if app.geo.is_some() { Color::Cyan } else { GRAY }),
    );
    let line = Line::from(vec![
        title,
        Span::raw(" "),
        pf_span,
        sep.clone(),
        state_span,
        sep.clone(),
        bl_span,
        sep.clone(),
        anchor_span,
        sep.clone(),
        geo_span,
    ]);
    f.render_widget(Paragraph::new(line), area);
}

fn draw_tabs(f: &mut Frame, app: &App, area: Rect) {
    let titles: Vec<Line> = Tab::ALL.iter().map(|t| Line::from(t.title())).collect();
    let tabs = Tabs::new(titles)
        .select(app.tab_index())
        .highlight_style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))
        .block(Block::default().borders(Borders::ALL).title("Abas (Tab ou 1-7)"));
    f.render_widget(tabs, area);
}

fn draw_footer(f: &mut Frame, app: &App, area: Rect) {
    let (txt, color) = match &app.toast {
        Some((m, _)) => (m.clone(), Color::Yellow),
        None => (help_for(app.tab).to_string(), GRAY),
    };
    f.render_widget(
        Paragraph::new(Line::from(Span::styled(txt, Style::default().fg(color)))),
        area,
    );
}

fn help_for(tab: Tab) -> &'static str {
    match tab {
        Tab::Dashboard => "1-7/Tab: abas · m: logs · v: velocidade · e: PF on/off · f: esvaziar · S: snapshot · R: restaurar · I: persistência no boot · n: notificações · j/k: estados · ?: help",
        Tab::Blocklist => "/: filtrar · a: adicionar · d: remover · p/P: aplicar · u: desbloquear · D: re-resolver · o: perfis · U: atualizar lista · x: exceções · Enter: detalhes · m: logs · ?: help",
        Tab::Apps => "j/↓: baixo · ↑/h: cima · b: bloquear IP · B: app todo · W: app MENOS este IP · k: derrubar conexão · d: nome · w: laudo whois do IP · m: logs · v: velocidade · Enter: detalhes",
        Tab::Dns => "digite domínio/IP + Enter: resolve · w: laudo whois completo (dono, país, abuso) · b: bloquear IP · L: teste de vazamento DNS · Esc: limpa · F1: help",
        Tab::Logs => "j/k ou PgUp/PgDn: rolar pflog · E: exportar histórico CSV · l: religar stream · v: velocidade · r: atualizar · ?: help · q: sair",
        Tab::Rules => "j/k ou ↑/↓: rolar · PgUp/PgDn: rápido · r: atualizar · m: logs · ?: help · q: sair",
        Tab::Lulu => "r: atualizar · m: logs · ?: help · q: sair",
    }
}

fn draw_dashboard(f: &mut Frame, app: &mut App, area: Rect) {
    // Layout espaçado: linha de cima (PF + gráficos), estados no meio, guia embaixo.
    // O .spacing(1) deixa 1 linha de respiro entre os painéis.
    let rows = Layout::vertical([
        Constraint::Length(18),
        Constraint::Min(4),
        Constraint::Length(8),
    ])
    .spacing(1)
    .split(area);
    let cols = Layout::horizontal([Constraint::Percentage(40), Constraint::Percentage(60)])
        .spacing(1)
        .split(rows[0]);
    let charts = Layout::vertical([Constraint::Length(5), Constraint::Min(3)])
        .spacing(1)
        .split(cols[1]);

    // Painel esquerdo: estado do PF, campo a campo, com explicação
    let mut lines: Vec<Line> = vec![];
    match &app.pf.error {
        Some(e) => {
            lines.push(Line::from(Span::styled(
                format!("pfctl: {e}"),
                Style::default().fg(Color::Red),
            )));
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "Dica: rode com `sudo pf-tui` (pfctl exige root).",
                Style::default().fg(Color::Yellow),
            )));
            lines.push(Line::from(Span::styled(
                "A blocklist continua editável e salva no arquivo.",
                Style::default().fg(GRAY),
            )));
        }
        None => {
            let st_color = if app.pf.enabled { Color::Green } else { Color::Red };
            lines.push(kv_desc("Status", &app.pf.status_line, st_color, "o PF está filtrando pacotes"));
            lines.push(kv_desc("Tabela", "pfpanel_block", Color::Cyan, "onde ficam os bloqueios"));
            lines.push(kv_desc(
                "Membros na tabela",
                &app.members.len().to_string(),
                Color::Green,
                "IPs bloqueados NESTE momento",
            ));
            lines.push(kv_desc(
                "Entradas salvas",
                &app.store.entries.len().to_string(),
                Color::Gray,
                "histórico persistente (arquivo JSON)",
            ));
            lines.push(kv_desc(
                "Exceções (W)",
                &app.exceptions.len().to_string(),
                Color::Magenta,
                "IPs que NUNCA são bloqueados (whitelist)",
            ));
            lines.push(kv_desc(
                "Estados ativos",
                &app.pf.total_states.to_string(),
                Color::Gray,
                "conexões abertas agora (painel à direita)",
            ));
            lines.push(kv_desc(
                "Anchor",
                if app.anchor_installed { "instalado" } else { "não instalado" },
                if app.anchor_installed { Color::Green } else { Color::Yellow },
                "garante bloqueios após reboot (--install)",
            ));
            let (boot_txt, boot_color, boot_desc) = if app.persist.daemon {
                (
                    "automático (daemon)",
                    Color::Green,
                    "ao ligar o Mac: PF ativo + blocklist aplicada",
                )
            } else if app.persist.anchor {
                (
                    "PARCIAL — aperte 'I'",
                    Color::Yellow,
                    "regras persistem, mas o PF e a tabela não ligam no boot",
                )
            } else {
                (
                    "ausente — aperte 'I'",
                    Color::Red,
                    "sem anchor nem daemon: nada sobrevive ao reboot",
                )
            };
            lines.push(kv_desc("Boot", boot_txt, boot_color, boot_desc));
            lines.push(kv_desc(
                "Notificações",
                if app.notify.notify { "ligadas" } else { "desligadas ('n' liga)" },
                if app.notify.notify { Color::Green } else { GRAY },
                "alerta de primeira conexão de app",
            ));
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "Contadores de pacotes:",
                Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
            )));
            for (k, v) in app.pf.counters.iter().take(3) {
                lines.push(kv(k, &v.to_string(), Color::Gray));
            }
        }
    }
    f.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: false }).block(
            Block::default()
                .borders(Borders::ALL)
                .title("PF (pfctl -s info) — o que significa cada linha")
                .padding(Padding::horizontal(1)),
        ),
        cols[0],
    );

    // Painel do meio: estados (rolável)
    let vh = rows[1].height.saturating_sub(2) as usize;
    if vh > 0 {
        if app.selected < app.scroll {
            app.scroll = app.selected;
        } else if app.selected >= app.scroll + vh {
            app.scroll = app.selected + 1 - vh;
        }
    }
    let mut lines: Vec<Line> = vec![];
    if app.states.is_empty() {
        lines.push(Line::from(Span::styled(
            "(nenhum estado — pfctl -ss vazio ou sem permissão)",
            Style::default().fg(GRAY),
        )));
    } else {
        for (i, s) in app.states.iter().enumerate().skip(app.scroll) {
            let style = if i == app.selected && app.selected < app.states.len() {
                sel_style()
            } else {
                Style::default().fg(if s.contains("ESTABLISHED") { Color::Gray } else { GRAY })
            };
            lines.push(Line::from(Span::styled(s.clone(), style)));
        }
    }
    f.render_widget(
        Paragraph::new(Text::from(lines))
            .wrap(Wrap { trim: false })
            .scroll((app.scroll as u16, 0))
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(format!(
                        "Estados ({}) — conexões de rede agora · j/k navega · 'm' logs · 'v' velocidade",
                        app.states.len()
                    )),
            ),
        rows[1],
    );

    // Painel de baixo: guia rápido (largura total, mais espaçado)
    let guide = vec![
        Line::from(vec![
            Span::styled(" BLOQUEAR    ", Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)),
            Span::styled(
                "aba 2 → 'a' (IP/rede/domínio) · aba 3 → 'b' bloqueia IP, 'B' o app inteiro,",
                Style::default().fg(Color::Gray),
            ),
        ]),
        Line::from(vec![
            Span::styled("             ", Style::default()),
            Span::styled(
                "'W' o app MENOS o IP selecionado · aba 4 → pesquise e 'b'",
                Style::default().fg(Color::Gray),
            ),
        ]),
        Line::from(vec![
            Span::styled(" DERRUBAR    ", Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)),
            Span::styled(
                "aba 3 → 'k' mata as conexões ATIVAS de um IP (o 'b' só vale p/ sessões novas)",
                Style::default().fg(Color::Gray),
            ),
        ]),
        Line::from(vec![
            Span::styled(" DESBLOQUEAR ", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            Span::styled(
                "aba 2 → 'u' tira da tabela · 'd' remove de vez · Dashboard 'f' esvazia tudo",
                Style::default().fg(Color::Gray),
            ),
        ]),
        Line::from(vec![
            Span::styled(" PERSISTÊNCIA ", Style::default().fg(Color::Blue).add_modifier(Modifier::BOLD)),
            Span::styled(
                "Dashboard 'I' instala o daemon de boot: PF ativo + blocklist aplicada ao ligar o Mac",
                Style::default().fg(Color::Gray),
            ),
        ]),
        Line::from(vec![
            Span::styled(" SEGURANÇA   ", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
            Span::styled(
                "S snapshot · R restaurar · o perfis · U blocklist pública (com preview)",
                Style::default().fg(Color::Gray),
            ),
        ]),
        Line::from(vec![
            Span::styled(" AUDITORIA   ", Style::default().fg(Color::Magenta).add_modifier(Modifier::BOLD)),
            Span::styled(
                "aba 5 Logs: quem o PF bloqueou de verdade · E exporta CSV · L: teste DNS",
                Style::default().fg(Color::Gray),
            ),
        ]),
    ];
    // Painel direito de cima: SPARKLINE — estados ativos ao longo do tempo
    let spark_title = format!(
        "Movimentação — estados ativos · amostra a cada {}s ('v' acelera) · agora: {}",
        app.refresh_secs, app.pf.total_states
    );
    f.render_widget(
        Sparkline::default()
            .data(&app.samples)
            .style(Style::default().fg(Color::Cyan))
            .block(Block::default().borders(Borders::ALL).title(spark_title)),
        charts[0],
    );

    // Painel direito de baixo: GRÁFICO DE BARRAS — apps com mais conexões gravadas
    let mut contagem: std::collections::HashMap<String, u64> = Default::default();
    for r in &app.hist.rows {
        *contagem.entry(r.app.clone()).or_insert(0) += 1;
    }
    let mut barras: Vec<(String, u64)> = contagem.into_iter().collect();
    barras.sort_by(|a, b| b.1.cmp(&a.1));
    barras.truncate(6);
    let bar_data: Vec<(&str, u64)> = barras.iter().map(|(k, v)| (k.as_str(), *v)).collect();
    if bar_data.is_empty() {
        f.render_widget(
            Paragraph::new(Span::styled(
                "(ainda nada — abra a aba 3 Apps: cada conexão observada entra aqui)",
                Style::default().fg(GRAY),
            ))
            .wrap(Wrap { trim: false })
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title("Top apps — conexões gravadas no histórico"),
            ),
            charts[1],
        );
    } else {
        let title = format!(
            "Top apps — {} conexão(ões) no histórico · detalhes: 'm' (Logs) · exportar: 'E'",
            app.hist.rows.len()
        );
        f.render_widget(
            BarChart::default()
                .data(&bar_data)
                .bar_width(9)
                .bar_gap(1)
                .bar_style(Style::default().fg(Color::Blue))
                .value_style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))
                .block(Block::default().borders(Borders::ALL).title(title)),
            charts[1],
        );
    }

    f.render_widget(
        Paragraph::new(guide).block(
            Block::default()
                .borders(Borders::ALL)
                .title("Guia rápido — tudo que o pf-tui faz · 'm' logs agora · 'v' velocidade")
                .padding(Padding::horizontal(1)),
        ),
        rows[2],
    );
}

fn draw_blocklist(f: &mut Frame, app: &mut App, area: Rect) {
    let entries = app.filtered_entries();
    let filter_txt = if app.filter.is_empty() && !app.filtering {
        String::new()
    } else {
        format!(" · filtro: {}", app.filter)
    };
    let title = format!(
        "Blocklist — {} entradas · a: adicionar · d: remover · p/P: aplicar · u: tirar · o: perfis · U: atualizar · x: exceções{filter_txt}",
        entries.len()
    );
    let rows: Vec<Row> = entries
        .iter()
        .enumerate()
        .map(|(i, e)| {
            let status = if !app.pf_available() {
                ("n/a", GRAY)
            } else if app.exceptions.contains(&e.addr) {
                ("exceção", Color::Magenta)
            } else if app.members.contains(&e.addr) {
                ("ativo", Color::Green)
            } else {
                ("pendente", Color::Yellow)
            };
            let domain = e.domain.clone().unwrap_or_else(|| "—".into());
            Row::new(vec![
                Cell::from(e.addr.clone()),
                Cell::from(e.origin.clone()),
                Cell::from(domain),
                Cell::from(e.added_at.clone()),
                Cell::from(Span::styled(status.0, Style::default().fg(status.1))),
            ])
            .style(if i == app.selected { sel_style() } else { Style::default() })
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Percentage(26),
            Constraint::Percentage(24),
            Constraint::Percentage(20),
            Constraint::Percentage(16),
            Constraint::Percentage(14),
        ],
    )
    .header(
        Row::new(vec!["IP/CIDR", "Origem", "Domínio", "Adicionado", "Status"])
            .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
    )
    .block(Block::default().borders(Borders::ALL).title(title))
    .row_highlight_style(sel_style())
    .highlight_symbol("▶ ");

    let mut st = TableState::default().with_selected(Some(app.selected));
    f.render_stateful_widget(table, area, &mut st);
}

fn draw_apps(f: &mut Frame, app: &mut App, area: Rect) {
    if let Some(err) = &app.apps_err {
        f.render_widget(
            Paragraph::new(vec![
                Line::from(Span::styled(format!("lsof: {err}"), Style::default().fg(Color::Red))),
                Line::from(""),
                Line::from(Span::styled(
                    "Pressione r para tentar novamente (a aba replica o Wiretap via `lsof -i`).",
                    Style::default().fg(GRAY),
                )),
            ])
            .block(Block::default().borders(Borders::ALL).title("Apps")),
            area,
        );
        return;
    }
    let flat = app.flat_apps();
    let total = flat.len();
    let rows: Vec<Row> = flat
        .iter()
        .enumerate()
        .map(|(i, c)| {
            // repete nome/pid apenas na primeira linha do grupo de conexões
            let (name_cell, pid_cell) = if i == 0 || flat[i - 1].app != c.app {
                (c.app.clone(), c.pid.clone())
            } else {
                (String::new(), String::new())
            };
            let st_color = if c.state.contains("ESTABLISHED") { Color::Green } else { GRAY };
            let rating = apps::classify(&c.app, &c.remote);
            let (label, r_color) = match rating {
                apps::Rating::System => ("sistema", Color::Cyan),
                apps::Rating::Local => ("local", GRAY),
                apps::Rating::Normal => ("normal", Color::Green),
                apps::Rating::Attention => ("atenção", Color::Yellow),
            };
            // país (geolocalização offline)
            let ip = util::ip_from_endpoint(&c.remote).unwrap_or_default();
            let cc = app.country_of(&ip);
            let country_cell = if cc.is_empty() {
                Span::styled("—", Style::default().fg(GRAY))
            } else {
                Span::styled(cc.clone(), Style::default().fg(Color::Magenta))
            };
            // serviço da porta de destino
            let svc_cell = match apps::port_of(&c.remote) {
                Some(p) => {
                    let s = apps::service_name(p);
                    let style = if s == "?" { Style::default().fg(GRAY) } else { Style::default().fg(Color::Blue) };
                    Span::styled(s.to_string(), style)
                }
                None => Span::styled("—", Style::default().fg(GRAY)),
            };
            // nome reverso (PTR): resolvido automaticamente em segundo plano
            let ptr_cell = match app.ptrs.get(&ip).cloned() {
                Some(Some(n)) => Span::styled(n, Style::default().fg(Color::Cyan)),
                Some(None) => Span::styled("sem PTR", Style::default().fg(GRAY)),
                None => Span::styled("...", Style::default().fg(GRAY)),
            };
            let exc_cell = if ip.is_empty() || !app.exceptions.contains(&ip) {
                Span::styled("", Style::default())
            } else {
                Span::styled("W", Style::default().fg(Color::Magenta).add_modifier(Modifier::BOLD))
            };
            Row::new(vec![
                Cell::from(Span::styled(name_cell, Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))),
                Cell::from(pid_cell),
                Cell::from(country_cell),
                Cell::from(c.remote.clone()),
                Cell::from(svc_cell),
                Cell::from(Span::styled(c.state.clone(), Style::default().fg(st_color))),
                Cell::from(ptr_cell),
                Cell::from(Span::styled(label.to_string(), Style::default().fg(r_color))),
                Cell::from(exc_cell),
            ])
            .style(if i == app.selected { sel_style() } else { Style::default() })
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(16),
            Constraint::Length(7),
            Constraint::Length(5),
            Constraint::Percentage(19),
            Constraint::Length(10),
            Constraint::Length(11),
            Constraint::Percentage(20),
            Constraint::Length(9),
            Constraint::Length(2),
        ],
    )
    .header(
        Row::new(vec![
            "App", "PID", "País", "Destino remoto", "Serviço", "Estado", "Nome (PTR)", "Avaliação", "W",
        ])
        .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
    )
    .block(
        Block::default().borders(Borders::ALL).title(format!(
            "Apps — {} proc · {} conex · auto {}s ('v' muda) · b/B/W: bloquear · k: derrubar · d: nome",
            app.apps.len(),
            total,
            app.refresh_secs
        )),
    )
    .row_highlight_style(sel_style())
    .highlight_symbol("▶ ");

    let mut st = TableState::default().with_selected(Some(app.selected));
    f.render_stateful_widget(table, area, &mut st);
}

fn draw_dns(f: &mut Frame, app: &mut App, area: Rect) {
    let v = Layout::vertical([Constraint::Length(3), Constraint::Min(0)]).split(area);

    let input_title = if app.dns_busy {
        "DNS — resolvendo...".to_string()
    } else {
        "DNS — domínio ou IP · Enter resolve · b bloqueia IP do resultado · L teste de vazamento · Esc limpa".to_string()
    };
    f.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(" › ", Style::default().fg(Color::Cyan)),
            Span::styled(app.dns_input.clone(), Style::default().add_modifier(Modifier::BOLD)),
            Span::styled("█", Style::default().fg(GRAY)),
        ]))
        .block(Block::default().borders(Borders::ALL).title(input_title)),
        v[0],
    );

    let mut lines: Vec<Line> = vec![];
    if app.dns_results.is_empty() && !app.dns_busy {
        lines.push(Line::from(Span::styled(
            "(sem resultados — digite algo como exemplo.com ou 8.8.8.8 e pressione Enter; 'L' testa vazamento DNS)",
            Style::default().fg(GRAY),
        )));
    }
    for (i, s) in app.dns_results.iter().enumerate() {
        let style = if i == app.selected {
            sel_style()
        } else if s.starts_with("Erro") {
            Style::default().fg(Color::Red)
        } else {
            Style::default().fg(Color::Gray)
        };
        lines.push(Line::from(Span::styled(s.clone(), style)));
    }
    f.render_widget(
        Paragraph::new(Text::from(lines))
            .wrap(Wrap { trim: false })
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(format!("Resultados ({})", app.dns_results.len())),
            ),
        v[1],
    );
}

fn draw_logs(f: &mut Frame, app: &mut App, area: Rect) {
    let v = Layout::vertical([Constraint::Length(4), Constraint::Percentage(52), Constraint::Min(0)])
        .spacing(1)
        .split(area);

    // Sparkline (topo): eventos do pflog por janela de tempo — a "movimentação"
    // dos bloqueios. Barra subindo = o PF está derrubando pacotes agora.
    let janela = app.refresh_secs.min(2).max(1);
    let spark_title = if app.logs_rx.is_some() {
        format!("Movimentação dos bloqueios — eventos por janela de {janela}s ('v' acelera)")
    } else {
        format!("Movimentação dos bloqueios — stream não iniciado ('l' religa) · janela {janela}s")
    };
    f.render_widget(
        Sparkline::default()
            .data(&app.log_samples)
            .style(Style::default().fg(Color::Red))
            .block(Block::default().borders(Borders::ALL).title(spark_title)),
        v[0],
    );

    // Painel de cima: pflog (bloqueios reais do PF)
    let mut lines: Vec<Line> = vec![];
    let err = app.logs_err.clone();
    if let Some(e) = &err {
        lines.push(Line::from(Span::styled(
            format!("pflog indisponível: {e}"),
            Style::default().fg(Color::Yellow),
        )));
        lines.push(Line::from(Span::styled(
            "Sem root o /var/log/pflog não pode ser lido e o pflog0 não existe sem PF ativo.",
            Style::default().fg(GRAY),
        )));
        lines.push(Line::from(Span::styled(
            "Rode com `sudo pf-tui` e confirme que o PF está ativo ('e' no Dashboard).",
            Style::default().fg(GRAY),
        )));
        lines.push(Line::from(Span::styled(
            "O painel de baixo (histórico de apps) funciona mesmo assim.",
            Style::default().fg(GRAY),
        )));
    } else if app.logs.is_empty() {
        lines.push(Line::from(Span::styled(
            "(nenhum bloqueio registrado — assim que uma regra `block log` derrubar",
            Style::default().fg(GRAY),
        )));
        lines.push(Line::from(Span::styled(
            " um pacote, a linha aparece aqui em tempo real)",
            Style::default().fg(GRAY),
        )));
    } else {
        for (i, r) in app.logs.iter().enumerate() {
            let (color, act) = if r.action == "block" {
                (Color::Red, "BLOCK")
            } else if r.action == "pass" {
                (Color::Green, "PASS")
            } else {
                (GRAY, "?")
            };
            let style = if i == app.selected { sel_style() } else { Style::default().fg(color) };
            lines.push(Line::from(Span::styled(format!("[{act:>5}] {dir:>3}  {raw}", act = act, dir = r.dir, raw = r.raw), style)));
        }
    }
    f.render_widget(
        Paragraph::new(Text::from(lines))
            .wrap(Wrap { trim: false })
            .scroll((app.scroll as u16, 0))
            .block(
                Block::default().borders(Borders::ALL).title(format!(
                    "Log do PF (pflog) — {} evento(s) · bloqueios REAIS aplicados pelas suas regras · j/k rola",
                    app.logs.len()
                )),
            ),
        v[1],
    );

    // Painel de baixo: histórico de apps (persistente)
    let hist_total = app.hist.rows.len();
    let mostrar = 14;
    let start = hist_total.saturating_sub(mostrar);
    let mut hl: Vec<Line> = vec![];
    if hist_total == 0 {
        hl.push(Line::from(Span::styled(
            "(histórico vazio — abra a aba 3 Apps; cada conexão observada fica gravada aqui)",
            Style::default().fg(GRAY),
        )));
    } else {
        hl.push(Line::from(Span::styled(
            "  quando                app                  ip:porta          país  estado",
            Style::default().fg(Color::Cyan),
        )));
        for r in &app.hist.rows[start..] {
            let star = if r.first { "*" } else { " " };
            hl.push(Line::from(Span::styled(
                format!(
                    "{star} {ts}  {app:<20} {ip:>15}:{port:<5} {cc:>3}   {state}",
                    ts = r.ts,
                    app = truncate(&r.app, 20),
                    ip = r.ip,
                    port = r.port,
                    cc = if r.country.is_empty() { "—".to_string() } else { r.country.clone() },
                    state = r.state
                ),
                Style::default().fg(if r.first { Color::Yellow } else { GRAY }),
            )));
        }
        hl.push(Line::from(""));
        hl.push(Line::from(Span::styled(
            "* = primeira vez que este app falou com este IP (alerta) · E exporta tudo para CSV",
            Style::default().fg(GRAY),
        )));
    }
    f.render_widget(
        Paragraph::new(hl)
            .wrap(Wrap { trim: false })
            .block(
                Block::default().borders(Borders::ALL).title(format!(
                    "Histórico de conexões por app — {} registro(s) · E: exportar CSV",
                    hist_total
                )),
            ),
        v[2],
    );
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() > n {
        let cut: String = s.chars().take(n.saturating_sub(1)).collect();
        format!("{cut}…")
    } else {
        s.to_string()
    }
}

fn draw_rules(f: &mut Frame, app: &mut App, area: Rect) {
    let text = app.rules_text.join("\n");
    f.render_widget(
        Paragraph::new(text)
            .wrap(Wrap { trim: false })
            .scroll((app.scroll as u16, 0))
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title("Regras (pfctl -sr) — j/k rola"),
            ),
        area,
    );
}

fn draw_lulu(f: &mut Frame, app: &App, area: Rect) {
    let mut lines: Vec<Line> = vec![];
    if app.lulu_app {
        lines.push(Line::from(Span::styled(
            "LuLu detectado em /Applications/LuLu.app",
            Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
        )));
    } else {
        lines.push(Line::from(Span::styled(
            "LuLu não encontrado em /Applications/LuLu.app",
            Style::default().fg(Color::Yellow),
        )));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Como a integração funciona:",
        Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
    )));
    lines.push(Line::from(Span::styled(
        "· O LuLu bloqueia APPS (camada de socket) e não oferece CLI oficial;",
        Style::default().fg(Color::Gray),
    )));
    lines.push(Line::from(Span::styled(
        "  o gerenciamento de regras de app continua dentro do próprio LuLu.",
        Style::default().fg(Color::Gray),
    )));
    lines.push(Line::from(Span::styled(
        "· O pf-tui bloqueia IPs/REDES na camada de pacotes (PF) — complemento do LuLu.",
        Style::default().fg(Color::Gray),
    )));
    lines.push(Line::from(Span::styled(
        "· Aba Apps replica o monitoramento por-processo do Wiretap via lsof.",
        Style::default().fg(Color::Gray),
    )));
    if !app.lulu_files.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "Arquivos de estado/regras do LuLu (somente leitura):",
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        )));
        for (p, sz) in &app.lulu_files {
            lines.push(Line::from(Span::styled(
                format!("  {p}  ({sz})"),
                Style::default().fg(Color::Gray),
            )));
        }
    }
    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(Block::default().borders(Borders::ALL).title("LuLu (integração)")),
        area,
    );
}

fn popup_area(r: Rect, w: u16, h: u16) -> Rect {
    let x = r.x + r.width.saturating_sub(w) / 2;
    let y = r.y + r.height.saturating_sub(h) / 2;
    Rect { x, y, width: w.min(r.width), height: h.min(r.height) }
}

/// Estima quantas LINHAS RENDERIZADAS um parágrafo com wrap vai ocupar na
/// largura dada (linha longa quebra em 2+). Usado para limitar a rolagem dos
/// popups Help/Glossário ao conteúdo REAL (sem isso a rolagem para antes do
/// fim ou o popup fica em branco).
fn est_rows(lines: &[Line<'static>], width: usize) -> usize {
    let w = width.max(4);
    lines
        .iter()
        .map(|l| {
            let txt: String = l.spans.iter().map(|s| s.content.as_ref()).collect();
            let len = txt.chars().count();
            ((len + w - 1) / w).max(1)
        })
        .sum()
}

fn draw_popup(f: &mut Frame, app: &mut App) {
    let full = f.area();
    let is_big = matches!(app.popup, Some(Popup::Help) | Some(Popup::Glossary));
    let is_msg = matches!(app.popup, Some(Popup::Msg(_)));
    let is_list = matches!(app.popup, Some(Popup::Profiles) | Some(Popup::Exceptions));
    let (w, h) = if is_big {
        (76, full.height.saturating_sub(4).min(42))
    } else if is_msg {
        // laudos whois são longos: popup alto e ROLÁVEL (j/k/PgUp/PgDn)
        (70, full.height.saturating_sub(4).min(30).max(10))
    } else if is_list {
        (58, full.height.saturating_sub(6).min(18).max(8))
    } else {
        (62, 12)
    };
    let area = popup_area(full, w, h);
    f.render_widget(Clear, area);
    match app.popup.as_ref().unwrap() {
        Popup::Add(input, kind) => {
            let (title, hint) = match kind {
                InputKind::BlockAddr => (
                    "Adicionar à blocklist",
                    vec![
                        Line::from(Span::styled("Formatos: IP (1.2.3.4) · rede (10.0.0.0/24) · domínio", Style::default().fg(GRAY))),
                        Line::from(Span::styled("(domínio é resolvido e todos os IPs entram na tabela)", Style::default().fg(GRAY))),
                    ],
                ),
                InputKind::ProfileName => (
                    "Salvar perfil — nome do perfil",
                    vec![
                        Line::from(Span::styled("A blocklist ATUAL inteira será salva neste nome.", Style::default().fg(GRAY))),
                        Line::from(Span::styled("Ex.: Casa · Trabalho · Viagem · Modo-estrito", Style::default().fg(GRAY))),
                    ],
                ),
            };
            let mut lines = vec![
                Line::from(vec![
                    Span::styled(" › ", Style::default().fg(Color::Cyan)),
                    Span::styled(input.clone(), Style::default().add_modifier(Modifier::BOLD)),
                    Span::styled("█", Style::default().fg(GRAY)),
                ]),
                Line::from(""),
            ];
            lines.extend(hint);
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled("Enter: confirmar · Esc: cancelar", Style::default().fg(Color::Cyan))));
            f.render_widget(
                Paragraph::new(lines)
                    .wrap(Wrap { trim: false })
                    .block(Block::default().borders(Borders::ALL).title(title).border_style(Style::default().fg(Color::Cyan))),
                area,
            );
        }
        Popup::Confirm(a) => {
            let q = match a {
                ConfirmAction::DeleteEntry(x) => format!("Remover '{x}' da blocklist e da tabela PF?"),
                ConfirmAction::UnpushEntry(x) => format!("Retirar '{x}' apenas da tabela PF (mantém salvo)?"),
                ConfirmAction::TogglePf(true) => "ATIVAR o PF (pfctl -e)?".to_string(),
                ConfirmAction::TogglePf(false) => "DESATIVAR o PF (pfctl -d)? Todo o firewall fica sem efeito.".to_string(),
                ConfirmAction::FlushTable => "Esvaziar a tabela pfpanel_block? O arquivo salvo é mantido (P reaplica).".to_string(),
                ConfirmAction::RefreshDomains => "Re-resolver todos os domínios salvos e reconstruir as entradas?".to_string(),
                ConfirmAction::KillState(ip, app) => format!(
                    "Derrubar AGORA as conexões ativas com {ip} ({app})?\npfctl -k mata os estados abertos nos dois sentidos.\nO 'b' continua necessário para bloquear sessões novas."
                ),
                ConfirmAction::BlockAppExcept(ips, exc, app) => format!(
                    "Bloquear {n} IP(s) do app '{app}' e manter '{exc}' como EXCEÇÃO?\n(nunca será bloqueado; em pfpanel_allow)",
                    n = ips.len()
                ),
                ConfirmAction::ApplyProfile(name) => format!(
                    "Aplicar o perfil '{name}'?\nA blocklist atual será SUBSTITUÍDA pelas entradas do perfil.\nDica: salve o estado atual como perfil antes ('s')."
                ),
                ConfirmAction::DeleteProfile(name) => format!("Apagar o perfil '{name}'? (a blocklist atual não é tocada)"),
                ConfirmAction::ApplyUpdate(src, ips) => format!(
                    "Adicionar {n} IP(s) novos de '{src}' à blocklist?\nOrigem das entradas: list:{src}\nPara desfazer depois: filtre por '{src}' na aba 2 e remova.",
                    n = ips.len()
                ),
                ConfirmAction::RestoreSnapshot(dir) => format!(
                    "Restaurar o snapshot mais recente?\n{dir}\n\nRestaura blocklist, exceções, perfis e (como root, com\nvalidação pfctl) pf.conf + anchor. Estado atual vira o do snapshot."
                ),
                ConfirmAction::InstallDaemon => format!(
                    "Instalar o daemon de persistência no boot?\n\nCopia o binário para {bin} e cria o LaunchDaemon\n/Library/LaunchDaemons/br.pftui.boot.plist, que roda\n'pf-tui --boot' ao LIGAR o Mac: ativa o PF e aplica a\nblocklist inteira (FireHOL incluída) sem abrir a TUI.\n\nSe você tinha um script próprio com pfctl -E, ele sobra —\npode removê-lo depois.",
                    bin = boot::INSTALL_BIN
                ),
            };
            let lines = vec![
                Line::from(q),
                Line::from(""),
                Line::from(Span::styled("Enter: confirmar · Esc: cancelar", Style::default().fg(Color::Cyan))),
            ];
            f.render_widget(
                Paragraph::new(lines)
                    .wrap(Wrap { trim: false })
                    .block(Block::default().borders(Borders::ALL).title("Confirmar").border_style(Style::default().fg(Color::Red))),
                area,
            );
        }
        Popup::Msg(text) => {
            let mut lines: Vec<Line> = text
                .lines()
                .map(|l| Line::from(l.to_string()))
                .collect();
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "j/k ou PgUp/PgDn: rola · Enter/Esc: fecha",
                Style::default().fg(Color::Cyan),
            )));
            let visivel = area.height.saturating_sub(2) as usize;
            let total = est_rows(&lines, area.width.saturating_sub(2) as usize);
            let max = total.saturating_sub(visivel.max(1));
            app.popup_scroll = app.popup_scroll.min(max);
            f.render_widget(
                Paragraph::new(lines)
                    .wrap(Wrap { trim: false })
                    .scroll((app.popup_scroll as u16, 0))
                    .block(Block::default().borders(Borders::ALL).title("Informação").border_style(Style::default().fg(Color::Cyan))),
                area,
            );
        }
        Popup::Help => {
            let lines = help_lines();
            let visivel = area.height.saturating_sub(2) as usize;
            let total = est_rows(&lines, area.width.saturating_sub(2) as usize);
            let max = total.saturating_sub(visivel.max(1));
            app.popup_scroll = app.popup_scroll.min(max);
            f.render_widget(
                Paragraph::new(lines)
                    .wrap(Wrap { trim: false })
                    .scroll((app.popup_scroll as u16, 0))
                    .block(
                        Block::default()
                            .borders(Borders::ALL)
                            .title("Help geral — j/k rola · Esc fecha")
                            .border_style(Style::default().fg(Color::Cyan)),
                    ),
                area,
            );
        }
        Popup::Glossary => {
            let lines = glossary_lines(app.tab);
            // nunca rolar além do fim (senão o popup fica em branco)
            let visivel = area.height.saturating_sub(2) as usize;
            let total = est_rows(&lines, area.width.saturating_sub(2) as usize);
            let max = total.saturating_sub(visivel.max(1));
            app.popup_scroll = app.popup_scroll.min(max);
            f.render_widget(
                Paragraph::new(lines)
                    .wrap(Wrap { trim: false })
                    .scroll((app.popup_scroll as u16, 0))
                    .block(
                        Block::default()
                            .borders(Borders::ALL)
                            .title(format!("Glossário da aba {} — j/k rola · Esc fecha", app.tab.title()))
                            .border_style(Style::default().fg(Color::Cyan)),
                    ),
                area,
            );
        }
        Popup::Profiles => {
            let names = app.profiles_list();
            let active = &app.profiles.active;
            let mut lines: Vec<Line> = vec![];
            if names.is_empty() {
                lines.push(Line::from(Span::styled(
                    "(nenhum perfil ainda — 's' salva a blocklist atual como perfil novo)",
                    Style::default().fg(GRAY),
                )));
            } else {
                for (i, n) in names.iter().enumerate() {
                    let marker = if *n == *active { " ← em uso" } else { "" };
                    let n_entries = app
                        .profiles
                        .map
                        .get(n)
                        .map(|v| v.len())
                        .unwrap_or(0);
                    let style = if i == app.selected { sel_style() } else { Style::default().fg(Color::Gray) };
                    lines.push(Line::from(Span::styled(
                        format!("  {n}  ({n_entries} entradas){marker}"),
                        style,
                    )));
                }
            }
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "Enter: aplicar perfil (substitui a blocklist atual) · 's': salvar atual como perfil",
                Style::default().fg(Color::Cyan),
            )));
            lines.push(Line::from(Span::styled(
                "'x': apagar perfil selecionado · j/k navega · Esc fecha",
                Style::default().fg(Color::Cyan),
            )));
            f.render_widget(
                Paragraph::new(lines)
                    .wrap(Wrap { trim: false })
                    .block(Block::default().borders(Borders::ALL).title("Perfis (Casa / Trabalho / Viagem...)").border_style(Style::default().fg(Color::Cyan))),
                area,
            );
        }
        Popup::Exceptions => {
            let list = &app.exceptions;
            let mut lines: Vec<Line> = vec![];
            if list.is_empty() {
                lines.push(Line::from(Span::styled(
                    "(nenhuma exceção — 'W' na aba 3 Apps bloqueia o app inteiro",
                    Style::default().fg(GRAY),
                )));
                lines.push(Line::from(Span::styled(
                    " EXCETO o IP selecionado, criando uma exceção aqui)",
                    Style::default().fg(GRAY),
                )));
            } else {
                lines.push(Line::from(Span::styled(
                    "IPs que NUNCA são bloqueados (tabela <pfpanel_allow>):",
                    Style::default().fg(Color::Magenta),
                )));
                for (i, ip) in list.iter().enumerate() {
                    let style = if i == app.selected { sel_style() } else { Style::default().fg(Color::Gray) };
                    lines.push(Line::from(Span::styled(format!("  {ip}"), style)));
                }
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    "'x' remove a exceção selecionada (volta a poder ser bloqueada)",
                    Style::default().fg(Color::Cyan),
                )));
            }
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled("Esc fecha", Style::default().fg(Color::Cyan))));
            f.render_widget(
                Paragraph::new(lines)
                    .wrap(Wrap { trim: false })
                    .block(Block::default().borders(Borders::ALL).title("Exceções (whitelist)").border_style(Style::default().fg(Color::Magenta))),
                area,
            );
        }
    }
}

fn hl_section(s: &str) -> Line<'static> {
    Line::from(Span::styled(
        s.to_string(),
        Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
    ))
}

fn hl_text(s: &str) -> Line<'static> {
    Line::from(Span::styled(s.to_string(), Style::default().fg(Color::Gray)))
}

fn hl_key(s: &str) -> Line<'static> {
    Line::from(Span::styled(
        s.to_string(),
        Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
    ))
}

fn help_lines() -> Vec<Line<'static>> {
    vec![
        hl_section("O QUE É O pf-tui"),
        hl_text("  Painel do firewall PF do macOS. Os bloqueios ficam na tabela <pfpanel_block>"),
        hl_text("  (IPs/redes) com regras `block drop quick` do anchor pf.panel. IPs na tabela"),
        hl_text("  <pfpanel_allow> NUNCA são bloqueados (whitelist). O LuLu bloqueia APPS; o"),
        hl_text("  pf-tui complementa bloqueando IPs/redes para todo o sistema."),
        Line::from(""),
        hl_section("AS ABAS (Tab troca · teclas 1-7 vão direto)"),
        hl_key("  1 Dashboard  visão geral, snapshot S/R, notificações n"),
        hl_key("  2 Blocklist  bloqueios: adicionar, remover, perfis 'o', atualizar 'U'"),
        hl_key("  3 Apps       monitor de conexões por app (Wiretap), bloquear b/B/W, k, d"),
        hl_key("  4 DNS        domínio→IP e IP→nome; 'w' laudo whois; 'L' teste de vazamento"),
        hl_key("  5 Logs      bloqueios REAIS do PF (pflog) + histórico por app; 'E' CSV"),
        hl_key("  6 Regras     regras ativas do PF (pfctl -sr), somente leitura"),
        hl_key("  7 LuLu       integração de leitura com o app LuLu"),
        Line::from(""),
        hl_section("VER A MOVIMENTAÇÃO (gráficos e atalhos globais)"),
        hl_text("  'm' — pula para a aba 5 Logs de QUALQUER aba: pflog ao vivo + histórico por app"),
        hl_text("  'v' — velocidade do refresh automático: 5s → 2s → 1s → 5s (Apps/Dashboard/Logs)"),
        hl_text("  O Dashboard tem DOIS gráficos:"),
        hl_text("    · sparkline ciano (Movimentação) — cada barra é 1 amostra dos estados ativos;"),
        hl_text("      a altura = nº de sessões de rede naquele instante. Barras subindo de repente"),
        hl_text("      = algo novo começou a falar na rede: abra a aba 3 Apps e veja quem é."),
        hl_text("    · barras azuis (Top apps) — os apps com mais conexões GRAVADAS no histórico."),
        hl_text("  A aba 5 Logs tem um sparkline VERMELHO: eventos de bloqueio por janela de tempo."),
        hl_text("  Exemplo prático: barras vermelhas crescem → 'm' já te levou aos Logs → linha"),
        hl_text("  [BLOCK] mostra QUEM → IP desconhecido? aba 3, 'd' descobre o nome, 'b' bloqueia."),
        Line::from(""),
        hl_section("IMPORTANTE: O PF BLOQUEIA POR IP, NÃO POR APP"),
        hl_text("  O firewall PF (como o iptables do Linux) só entende IP/porta/interface —"),
        hl_text("  não existe bloqueio por processo no PF do macOS. Quem bloqueia APPS de"),
        hl_text("  verdade é o LuLu (camada de socket). A aba Apps faz a ponte: mostra qual"),
        hl_text("  app conecta a qual IP, e você bloqueia esse IP para todo o sistema."),
        Line::from(""),
        hl_section("COMO BLOQUEAR"),
        hl_text("  Aba 2 → 'a' e digite: IP (1.2.3.4) · rede (10.0.0.0/24) · domínio (exemplo.com)"),
        hl_text("  Aba 3 → 'b' bloqueia o IP do destino selecionado"),
        hl_text("          'B' bloqueia TODOS os IPs de destino do app"),
        hl_text("          'W' bloqueia o app inteiro EXCETO o IP selecionado (vira exceção)"),
        hl_text("          'k' derruba as conexões ATIVAS com o IP (pfctl -k) — o bloqueio"),
        hl_text("              ('b') vale para sessões novas; o 'k' mata as que já estavam abertas"),
        hl_text("          'd' descobre o nome/domínio do IP · 'w' LAUDO WHOIS do IP (dono do"),
        hl_text("          registro, país, faixa CIDR, contato de abuso) · Enter: detalhes"),
        hl_text("  Aba 4 → pesquise o domínio/IP, Enter resolve, 'b' bloqueia, 'w' laudo completo"),
        Line::from(""),
        hl_section("COMO DESBLOQUEAR (aba 2)"),
        hl_text("  'u' — retira APENAS da tabela PF (mantém salvo no arquivo)"),
        hl_text("  'd' — remove de vez (arquivo + tabela)"),
        hl_text("  'f' no Dashboard — esvazia a tabela inteira (arquivo mantido; 'P' reaplica)"),
        hl_text("  exceção errada? — 'x' na aba 2 abre a whitelist e 'x' remove a seleção"),
        Line::from(""),
        hl_section("EXCEÇÕES / WHITELIST (pfpanel_allow)"),
        hl_text("  IP em <pfpanel_allow> NUNCA é bloqueado, mesmo se estiver na blocklist —"),
        hl_text("  no anchor, as regras `pass quick` da whitelist vêm ANTES dos `block quick`."),
        hl_text("  Crie com 'W' na aba 3 (bloquear app exceto este IP); gerencie com 'x' na aba 2."),
        hl_text("  Uso típico: apps com CDN — bloqueia telemetria, mantém o domínio do serviço."),
        Line::from(""),
        hl_section("PERFIS ('o' na aba 2)"),
        hl_text("  Conjuntos nomeados de blocklist (Casa / Trabalho / Viagem). 's' salva a"),
        hl_text("  lista atual com um nome; Enter aplica (SUBSTITUI a lista atual, com"),
        hl_text("  confirmação); 'x' apaga. Fica em profiles.json e sobrevive a reboot."),
        Line::from(""),
        hl_section("BLOCKLIST PÚBLICA ('U' na aba 2)"),
        hl_text("  Baixa firehol_level1 (IPs maliciosos conhecidos: scanners, botnets) e"),
        hl_text("  abre um PREVIEW — nada entra sem você confirmar no popup. As entradas"),
        hl_text("  ganham origem list:firehol_level1; para desfazer, filtre por esse texto"),
        hl_text("  na aba 2 e remova. Para mais listas, edite BLOCKLIST_URL em app.rs."),
        Line::from(""),
        hl_section("SNAPSHOT / RESTAURAR ('S' e 'R' no Dashboard)"),
        hl_text("  'S' salva TUDO em ~/pf-tui-backups/snapshot-<data>: pf.conf, anchor,"),
        hl_text("  blocklist, exceções, perfis e o estado da tabela. 'R' restaura o mais"),
        hl_text("  recente: como root valida o pf.conf com pfctl -n ANTES de aplicar."),
        hl_text("  Recomendado: 'S' antes de qualquer mudança grande (ex.: aplicar perfil)."),
        Line::from(""),
        hl_section("PERSISTÊNCIA NO BOOT ('I' no Dashboard)"),
        hl_text("  Ao LIGAR o Mac o PF começa DESATIVADO e a tabela de bloqueios vazia —"),
        hl_text("  comportamento do macOS, não bug do pf-tui. Por isso, abrindo a TUI você"),
        hl_text("  via 'ativo' virar pendente até apertar 'P'. O pf-tui resolve sozinho:"),
        hl_text("  'I' instala o daemon de boot (LaunchDaemon) que roda 'pf-tui --boot' no"),
        hl_text("  boot: ativa o PF (pfctl -e) e importa a blocklist INTEIRA (FireHOL incluída)"),
        hl_text("  para a tabela, SEM abrir a interface. O '--install' também o instala e o"),
        hl_text("  '--uninstall' remove. Relatório de cada boot: /var/log/pf-tui-boot.log."),
        hl_text("  Se você tinha um script próprio com pfctl -E, o daemon o substitui."),
        Line::from(""),
        hl_section("LOGS (aba 5) — o PF BATEU em alguém?"),
        hl_text("  Painel de cima: eventos do pflog (/var/log/pflog via tcpdump) — os"),
        hl_text("  bloqueios REAIS que suas regras aplicaram, ao vivo. Exige sudo e PF ativo."),
        hl_text("  Painel de baixo: histórico persistente de TODAS as conexões de apps que"),
        hl_text("  o pf-tui já viu (mesmo as que já fecharam e sumiram do lsof). '*' marca"),
        hl_text("  a primeira vez de cada app→IP. 'E' exporta tudo para CSV."),
        Line::from(""),
        hl_section("NOTIFICAÇÕES ('n' no Dashboard)"),
        hl_text("  Ligadas: quando um app conecta pela PRIMEIRA vez a um IP, o pf-tui mostra"),
        hl_text("  um alerta na tela E envia uma notificação do macOS (osascript)."),
        Line::from(""),
        hl_section("PAÍS (geolocalização offline)"),
        hl_text("  Se o script ./update-geoip.sh foi executado, a aba Apps mostra o PAÍS de"),
        hl_text("  cada destino (coluna magenta) sem consultar rede nenhuma. Sem a base,"),
        hl_text("  mostra '—'; 'g' na aba 3 recarrega após atualizar os CSVs."),
        Line::from(""),
        hl_section("OUTRAS TECLAS"),
        hl_text("  Enter (aba 2)      detalhes: origem, data, tipo, PTR e país"),
        hl_text("  'D'                re-resolve todos os domínios salvos (IPs mudam)"),
        hl_text("  '/'                filtra a Blocklist enquanto digita"),
        hl_text("  'e' / 'f'          liga/desliga PF · esvazia a tabela (com confirmação)"),
        hl_text("  'I' (Dashboard)    instala o daemon de persistência no boot (PF + blocklist"),
        hl_text("                     automáticos ao ligar o Mac; substitui o script pfctl -E)"),
        hl_text("  'L' (aba 4)        teste de vazamento DNS: resolvedores + quem fala :53"),
        hl_text("  'w' (abas 3 e 4)   LAUDO WHOIS do IP: dono do registro (OrgName/NetName),"),
        hl_text("                     faixa (NetRange/CIDR), país, e-mail de abuso + contexto"),
        hl_text("                     local: se já está na sua blocklist e conexões ativas."),
        hl_text("                     Útil quando o PTR não revela nada — o whois fala quem É."),
        hl_text("  'g' (aba 3)        recarrega a base de países"),
        hl_text("  'r'                atualiza PF, estados, regras, apps"),
        hl_text("  'i' ou F2          glossário da aba atual com exemplos"),
        hl_text("  'j'/'k' ou setas   navegam · 'q' sai · F1 abre este help"),
    ]
}

/// Glossário contextual: significado de cada coluna/estado/termo da aba, com exemplos.
fn glossary_lines(tab: Tab) -> Vec<Line<'static>> {
    match tab {
        Tab::Dashboard => vec![
            hl_section("O QUE ESTA TELA MOSTRA"),
            hl_text("  Painel geral do firewall PF do macOS. Cada número e termo explicado abaixo."),
            Line::from(""),
            hl_section("LINHA DO TOPO"),
            hl_key("  PF: ativo / inativo"),
            hl_text("    O serviço de firewall (packet filter) está ligado ou não. Exemplo: se um"),
            hl_text("    site parou de abrir depois de um bloqueio, comece conferindo se PF está ativo."),
            hl_key("  Estados: N"),
            hl_text("    Quantas sessões de rede o PF está rastreando AGORA (TCP/UDP). Cada site"),
            hl_text("    aberto, sincronização do iCloud ou vídeo no YouTube gera 1 ou mais estados."),
            hl_text("    Exemplo: 120 estados = 120 sessões de rede ativas no momento."),
            hl_key("  Blocklist: N salvos / M ativos"),
            hl_text("    salvos = entradas no arquivo blocklist.json (sobrevivem a reboot)."),
            hl_text("    ativos = quantas estão na tabela PF neste instante (bloqueando de fato)."),
            hl_text("    Se salvos > ativos, há pendentes: aba 2 e 'P' aplica."),
            hl_key("  Anchor: instalado / não instalado"),
            hl_text("    instalado = as regras do pf-tui recarregam sozinhas após reboot (feito pelo"),
            hl_text("    `sudo pf-tui --install`). não instalado = bloqueios só valem com a TUI aberta."),
            hl_key("  Boot: automático / PARCIAL / ausente"),
            hl_text("    automático = existe um daemon que, ao ligar o Mac, ATIVA o PF e aplica a"),
            hl_text("    blocklist inteira sem abrir a TUI (tecla 'I' instala). PARCIAL = as regras"),
            hl_text("    persistem, mas o PF não liga e a tabela não enche sozinha no boot. ausente ="),
            hl_text("    nada sobrevive ao reboot. Exemplo do problema resolvido: a lista do FireHOL"),
            hl_text("    estava salva mas, após reiniciar, só virava 'ativa' depois de apertar 'P'."),
            hl_key("  País: ok / n/d"),
            hl_text("    ok = a base offline de países foi carregada (update-geoip.sh) e a aba Apps"),
            hl_text("    mostra o país de cada destino. n/d = rode ./update-geoip.sh."),
            hl_key("  Exceções (W)"),
            hl_text("    Quantidade de IPs na whitelist <pfpanel_allow> — nunca são bloqueados."),
            Line::from(""),
            hl_section("PAINEL DA ESQUERDA — pfctl -s info"),
            hl_text("  Status e contadores internos do PF (pacotes vistos, bloqueados, etc.)."),
            hl_text("  Avisos normais do macOS: \"No ALTQ support\" e \"Use of -f option\" NÃO são erros."),
            Line::from(""),
            hl_section("PAINEL DA DIREITA — pfctl -s states"),
            hl_text("  Uma linha por sessão ativa. Formato: origem → destino (quem fala com quem)."),
            hl_text("  Exemplo: \"em0 tcp 192.168.1.10:52300 -> 17.249.252.4:5223\" = seu Mac falando"),
            hl_text("  com a Apple (push). Serve para conferir se um bloqueio \"pegou\": IP bloqueado"),
            hl_text("  NÃO deve aparecer aqui com sessão nova. Se já estava aberto antes do bloqueio,"),
            hl_text("  use 'k' na aba 3 para derrubar o estado ativo (pfctl -k)."),
            Line::from(""),
            hl_section("PAINEL DE BAIXO"),
            hl_key("  Guia rápido"),
            hl_text("    Resumo de TUDO que o pf-tui faz, agrupado por objetivo."),
            Line::from(""),
            hl_section("GRÁFICOS (coluna da direita)"),
            hl_key("  Movimentação (sparkline ciano)"),
            hl_text("    Cada barra = 1 amostra tirada a cada refresh; altura = nº de estados ativos."),
            hl_text("    Exemplo: barras sobem de 40 para 120 = algo novo começou a falar na rede."),
            hl_text("    'v' acelera as amostras (5s → 2s → 1s) para ver a mudança em tempo real."),
            hl_key("  Top apps (barras azuis)"),
            hl_text("    Apps com mais conexões GRAVADAS no histórico (o detalhe fica na aba 5)."),
            hl_text("    Exemplo: barra alta no 'chrome' = o Chrome foi o app mais ativo até agora."),
            Line::from(""),
            hl_key("  Teclas: 'm' pula para os Logs · 'v' velocidade · 'e' PF on/off · 'f' esvaziar"),
            hl_key("          'S' snapshot · 'R' restaurar · 'I' persistência no boot · 'n' notificações"),
            hl_key("          j/k navega estados"),
        ],
        Tab::Blocklist => vec![
            hl_section("O QUE ESTA ABA MOSTRA"),
            hl_text("  Sua lista de bloqueios: tudo que o pf-tui bloqueia (IP individual ou rede)."),
            Line::from(""),
            hl_section("COLUNAS"),
            hl_key("  Endereço"),
            hl_text("    IP individual (ex.: 1.2.3.4) ou rede em CIDR (ex.: 10.0.0.0/24 bloqueia os"),
            hl_text("    256 IPs de 10.0.0.0 a 10.0.0.255 de uma vez)."),
            hl_key("  Origem — de onde a entrada veio"),
            hl_text("    manual             = você digitou ('a')"),
            hl_text("    dns:nome           = veio da resolução de um domínio"),
            hl_text("    app:Nome           = bloqueio feito na aba 3 a partir de uma conexão de app"),
            hl_text("    list:firehol_level1 = veio da atualização de blocklist pública ('U')"),
            hl_key("  Domínio / Adicionado"),
            hl_text("    Domínio de origem (se houver) e data/hora da criação. 'D' re-resolve todos."),
            hl_key("  Status"),
            hl_text("    ativo    = está na tabela PF AGORA — bloqueando de verdade."),
            hl_text("    pendente = salvo no arquivo, mas NÃO aplicado — 'p' (esta) ou 'P' (todas)."),
            hl_text("    exceção  = está na WHITELIST (nunca é bloqueado, mesmo na lista)."),
            Line::from(""),
            hl_section("PERFIS ('o')"),
            hl_text("    Um perfil salva a blocklist inteira com um nome (Casa, Trabalho, Viagem)."),
            hl_text("    Aplicar um perfil SUBSTITUI a lista atual (pede confirmação). Exemplo: no"),
            hl_text("    perfil Viagem você bloqueia telemetria; em Casa só o essencial."),
            Line::from(""),
            hl_section("ATUALIZAÇÃO PÚBLICA ('U')"),
            hl_text("    Baixa firehol_level1 (IPs de botnets/scanners publicados pela FireHOL) e"),
            hl_text("    mostra um PREVIEW: quantos IPs são NOVOS. Só entra no popup de confirmação."),
            hl_text("    Desfazer: filtre '/' por list:firehol_level1 e remova ('d')."),
            Line::from(""),
            hl_section("EXCEÇÕES ('x')"),
            hl_text("    Lista a whitelist: IPs que NUNCA são bloqueados (vence os block, porque no"),
            hl_text("    anchor as regras pass vêm antes). 'x' na lista remove a exceção selecionada."),
            Line::from(""),
            hl_text("  Dica: '/' filtra enquanto digita; Enter mostra detalhes com PTR e país."),
        ],
        Tab::Apps => vec![
            hl_section("O QUE ESTA ABA MOSTRA"),
            hl_text("  Quem está conectando aonde: cada linha é uma conexão de um app seu para um"),
            hl_text("  destino na internet (replica o Wiretap via `lsof -i`, atualiza a cada 5s)."),
            Line::from(""),
            hl_section("COLUNAS"),
            hl_key("  App / PID"),
            hl_text("    Nome do processo e número do processo. Ex.: firefox, apsd (daemon Apple)."),
            hl_text("    Para ver de qual app é um PID: no terminal, `ps -p 398 -o command`."),
            hl_key("  País"),
            hl_text("    País do destino, pela base OFFLINE (update-geoip.sh) — sem consultar rede."),
            hl_text("    Ex.: chrome → 1.2.3.4:443 [CN] salta aos olhos. '—' = sem base ou IP local."),
            hl_key("  Destino remoto"),
            hl_text("    IP:porta do outro lado. Ex.: 17.249.252.4:5223 = push da Apple."),
            hl_key("  Serviço"),
            hl_text("    O que a porta costuma fazer: 443 https · 53 dns · 5353 mdns (Bonjour) ·"),
            hl_text("    5223 push-apple · 8080 http-alt · 7000 airplay. \"?\" = porta não catalogada."),
            hl_key("  Estado — fase da conexão TCP (exemplos)"),
            hl_text("    ESTABLISHED  conexão aberta e trafegando. Ex.: página carregando."),
            hl_text("    CLOSED       encerrada há pouco; some sozinha em segundos. Normal."),
            hl_text("    TIME_WAIT    encerrada, o sistema está limpando. Normal."),
            hl_text("    SYN_SENT     tentando conectar. Travada aqui = destino fora do ar OU"),
            hl_text("                 bloqueado pelo seu firewall — teste com 'k' e observe."),
            hl_text("    CLOSE_WAIT, FIN_WAIT, LAST_ACK — fases do encerramento; transitórias."),
            hl_text("    UDP (DNS, streaming) não tem estado: aparece sem nada ou com * ."),
            hl_key("  Nome (PTR) — domínio/nome do destino"),
            hl_text("    Nome publicado no DNS para aquele IP (ex.: 8.8.8.8 → dns.google). Resolvido"),
            hl_text("    automaticamente em segundo plano. \"sem PTR\" = o dono não publicou nome —"),
            hl_text("    comum em CDN/VPS e NÃO é erro. 'd' resolve de novo com popup explicativo."),
            hl_key("  Avaliação — heurística, NÃO é antivírus (exemplos)"),
            hl_text("    sistema  = daemon Apple conhecido. Ex.: apsd, cloudd, mDNSResponder."),
            hl_text("    local    = destino na sua máquina/rede. Bloquear pode quebrar a LAN."),
            hl_text("    normal   = porta de praxe: 443/80 (web), 53 (dns), 5223 (push), 123 (ntp)."),
            hl_text("    atenção  = porta incomum. Ex.: firefox → 1.2.3.4:9999. Inspecione com Enter."),
            hl_key("  W"),
            hl_text("    Marca \"W\" magenta = esse IP é EXCEÇÃO (whitelist): nunca será bloqueado."),
            Line::from(""),
            hl_section("COMO USAR (exemplo prático)"),
            hl_text("  1. Viu \"chrome → 1.2.3.4:8080\" com avaliação atenção e país estranho?"),
            hl_text("  2. 'd' → descobre o nome/domínio do IP (ex.: 1.2.3.4 → servidor-do-app.com)."),
            hl_text("  3. Enter → detalhes completos (PID, serviço, país, PTR, avaliação)."),
            hl_text("  4. 'b' bloqueia só o IP · 'B' bloqueia todos os IPs do app."),
            hl_text("     'W' bloqueia o app inteiro EXCETO o IP selecionado (CDN/telemetria!)."),
            hl_text("     'k' derruba as conexões JÁ abertas (o 'b' só vale para as novas)."),
            hl_text("  5. A entrada aparece na aba 2 com origem app:chrome, status ativo."),
            hl_text("  Para desfazer: aba 2 → 'u' ou 'd' na linha correspondente."),
            Line::from(""),
            hl_key("  Teclas: b · B · W · k (derrubar) · d · Enter · g (países) · j/↓ baixo · ↑/h cima"),
        ],
        Tab::Dns => vec![
            hl_section("O QUE ESTA ABA FAZ"),
            hl_text("  Consulta nomes e IPs antes de bloquear. Digite um domínio OU um IP e Enter."),
            hl_text("  Exemplo 1: digitar exemplo.com mostra os IPs dele. Exemplo 2: digitar 8.8.8.8"),
            hl_text("  mostra o nome do IP (dns.google)."),
            Line::from(""),
            hl_section("TERMOS DO RESULTADO"),
            hl_key("  A (direta) — nome → IP"),
            hl_text("    A consulta \"exemplo.com\" respondeu o IP 93.184.216.34. É o tipo mais comum."),
            hl_key("  AAAA (direta IPv6) — nome → IP versão 6"),
            hl_text("    Mesma coisa, mas para IPv6 (ex.: 2606:2800:220:1:248:1893:25c8:1946)."),
            hl_key("  PTR (reverso) — IP → nome"),
            hl_text("    Ex.: 8.8.8.8 → \"dns.google\". Ajuda a saber de quem é o IP."),
            hl_key("  \"PTR (sem registro reverso)\""),
            hl_text("    O dono daquele IP NÃO publicou um nome reverso. É MUITO comum e NÃO é erro:"),
            hl_text("    servidores de CDN, VPS e muitos provedores simplesmente não configuram PTR."),
            hl_text("    NÃO significa que o IP é ruim. O bloqueio funciona normalmente."),
            Line::from(""),
            hl_section("LAUDO COMPLETO ('w') — estilo whois"),
            hl_key("  O que faz"),
            hl_text("    Aperte 'w' (aba 4, com um domínio/IP digitado — ou na aba 3 com uma conexão"),
            hl_text("    selecionada) e o pf-tui monta um LAUDO do IP: tudo que dá para descobrir"),
            hl_text("    sobre ele de uma vez, num popup rolável (j/k ou PgUp/PgDn)."),
            hl_key("  O que vem no laudo"),
            hl_text("    · DNS do IP: PTR (nome reverso) — mesmo sem registro, o laudo diz isso."),
            hl_text("    · País (base offline): o mesmo dado da coluna País da aba 3."),
            hl_text("    · WHOIS (dono do registro): quem é o DONO do IP no registro mundial:"),
            hl_text("        Faixa (NetRange) ex.: 8.8.8.0 - 8.8.8.255 → rede inteira do dono"),
            hl_text("        Rede (CIDR)      ex.: 8.8.8.0/24 → pode bloquear a rede toda na aba 2"),
            hl_text("        Organização      ex.: GOOGLE → dono real do IP (Google)"),
            hl_text("        País do registro ex.: US → país declarado no registro"),
            hl_text("        Abuso (e-mail)   ex.: abuse@... → para DENUNCIAR o IP, não bloquear"),
            hl_text("        Registrado em    ex.: 1992-12-01 → quanto tempo o bloco existe"),
            hl_key("  Exemplo real"),
            hl_text("    8.8.8.8: PTR dns.google · Organização GOOGLE · Faixa 8.8.8.0/24 · País US."),
            hl_text("    Um IP sem PTR deixa na dúvida? O whois responde: se OrgName = Google/"),
            hl_text("    Cloudflare/Apple é serviço grande; se é \"VPS\"/\"bulletproof\"/país estranho"),
            hl_text("    junto de porta incomum, é suspeito — 'b' ou bloquee o CIDR inteiro."),
            hl_key("  Detalhes importantes"),
            hl_text("    · IP privado (10.x, 192.168.x, 127.x) não tem whois — o laudo avisa e não"),
            hl_text("      tenta (e NUNCA deve ir para a blocklist; é a sua própria rede)."),
            hl_text("    · O whois é consultado na internet pelo comando nativo do macOS e pode"),
            hl_text("      levar até 5s — o app avisa e continua respondendo enquanto consulta."),
            hl_text("    · No fim o laudo mostra contexto LOCAL: se o IP já está na sua blocklist,"),
            hl_text("      se está na whitelist e quantas conexões ativas tem AGORA."),
            Line::from(""),
            hl_section("TESTE DE VAZAMENTO DNS ('L')"),
            hl_text("    1. Resolvedores do sistema (scutil --dns): PARA ONDE suas consultas vão."),
            hl_text("       Se aparecer um resolvedor que você não configurou, é vazamento."),
            hl_text("    2. Quem fala porta 53 agora: processos consultando DNS neste instante."),
            hl_text("    3. O PF bloqueia CONEXÕES (IP:porta), não consultas DNS — um domínio que"),
            hl_text("       você bloqueou ainda \"resolve\"; quem falha é a conexão ao IP dele."),
            hl_text("       Para bloquear a resolução em si, use um resolvedor com filtro (NextDNS,"),
            hl_text("       Pi-hole) EM CONJUNTO com o pf-tui."),
            Line::from(""),
            hl_section("COMO USAR"),
            hl_text("  1. Digite o domínio suspeito (ex.: exemplo.com) e Enter."),
            hl_text("  2. ↑/↓ seleciona uma linha com IP."),
            hl_text("  3. 'b' bloqueia o IP selecionado (salva com origem dns:exemplo.com)."),
            hl_text("  4. Se o site usa vários IPs, bloqueie todos — ou 'a' na aba 2 com o domínio,"),
            hl_text("     que resolve e adiciona todos os IPs de uma vez."),
            hl_text("  F2 reabre este glossário. Esc limpa a busca."),
        ],
        Tab::Logs => vec![
            hl_section("O QUE ESTA ABA MOSTRA"),
            hl_key("  SPARKLINE VERMELHO (topo) — movimentação dos bloqueios"),
            hl_text("    Cada barra = nº de eventos do pflog numa janela de tempo (2s; 'v' muda p/ 1s)."),
            hl_text("    Barra subindo = o PF está derrubando pacotes AGORA. Zerado = rede calma OU"),
            hl_text("    stream não iniciado ('l' religa). Combine com o painel de cima para ver O QUE."),
            hl_key("  PAINEL DE CIMA — Log do PF (pflog)"),
            hl_text("    Os bloqueios REAIS que suas regras aplicaram, lidos do /var/log/pflog"),
            hl_text("    (via tcpdump; exige sudo e PF ativo — suas regras usam `block ... log`)."),
            hl_text("    Formato: [BLOCK] out <data> rule N: block out on en0: origem > destino."),
            hl_text("    Diferença-chave: a aba 6 mostra as REGRAS que existem; esta mostra se"),
            hl_text("    elas ATIRARAM em alguém. Se aqui aparece [BLOCK] para 1.2.3.4, funcionou."),
            hl_text("    PASS = pacote que passou (só aparece se você tem regras pass com log)."),
            hl_key("  PAINEL DE BAIXO — Histórico de conexões por app"),
            hl_text("    Tudo que a aba 3 Apps já observou, GRAVADO EM ARQUIVO (history.jsonl)."),
            hl_text("    Sobrevive ao fechamento da conexão e ao reinício do pf-tui: responde"),
            hl_text("    \"quem esse app acessou nas últimas 24h\" mesmo depois de sumir do lsof."),
            hl_text("    '*' (amarelo) = PRIMEIRA vez que aquele app falou com aquele IP —"),
            hl_text("    é o alerta de primeira conexão; com notificações ligadas ('n' no"),
            hl_text("    Dashboard) o macOS também avisa na hora."),
            Line::from(""),
            hl_section("TECLAS"),
            hl_text("    j/k ou PgUp/PgDn — rola o pflog · 'E' — exporta TODO o histórico para"),
            hl_text("    CSV em ~/pf-tui-historico-<data>.csv · 'l' — religa o stream do pflog."),
            hl_text("    'v' — acelera o refresh/amostragem (5s→2s→1s) · 'm' volta aqui de qualquer aba."),
            Line::from(""),
            hl_section("SE O PFLOG APARECE \"indisponível\""),
            hl_text("    1. rode com sudo (o arquivo /var/log/pflog é do root),"),
            hl_text("    2. confira se o PF está ativo ('e' no Dashboard),"),
            hl_text("    3. confira se há regras com log (as do anchor usam `block ... log`)."),
        ],
        Tab::Rules => vec![
            hl_section("O QUE ESTA ABA MOSTRA"),
            hl_text("  As regras carregadas no PF agora (saída de `pfctl -sr`). Somente leitura."),
            hl_text("  Tudo que aparece aqui está ATIVO — diferente da aba 2, que é a sua lista salva."),
            Line::from(""),
            hl_section("COMO LER UMA REGRA (exemplo)"),
            hl_text("  pass out log quick to <pfpanel_allow>"),
            hl_text("  block drop out log quick from any to <pfpanel_block>"),
            hl_text("    pass/block   = deixa passar / descarta (drop nem responde ao outro lado)"),
            hl_text("    out          = conexões de SAÍDA (seu Mac falando com a internet); in = entrada"),
            hl_text("    log          = registra no pflog (aparece na aba 5)"),
            hl_text("    quick        = decide na hora (se casar, não avalia as regras seguintes)"),
            hl_text("    <pfpanel_allow>  = WHITELIST: as regras pass vêm ANTES dos block, então"),
            hl_text("                       IPs aqui nunca são bloqueados"),
            hl_text("    <pfpanel_block>  = os IPs que você bloqueou"),
            hl_text("  Linhas de \"anchor \"pf.panel\"\" são as do pf-tui; as demais são do sistema Apple."),
            Line::from(""),
            hl_text("  Dica: após bloquear um IP, confira aqui se a tabela aparece; na aba 1 veja os"),
            hl_text("  estados; na aba 5 confira os bloqueios reais (pflog)."),
        ],
        Tab::Lulu => vec![
            hl_section("O QUE ESTA ABA MOSTRA"),
            hl_text("  Se o app LuLu (firewall de aplicativos da Objective-See) está instalado e"),
            hl_text("  onde ficam seus arquivos de regras/estado. Somente leitura."),
            Line::from(""),
            hl_section("POR QUE O LULU EXISTE AQUI"),
            hl_text("  LuLu   = bloqueia por APP (\"não deixo o Photoshop acessar a internet\")."),
            hl_text("  pf-tui = bloqueia por IP/rede (\"não deixo ninguém falar com 1.2.3.4\")."),
            hl_text("  São camadas diferentes e se complementam: o LuLu não tem CLI oficial, então"),
            hl_text("  o pf-tui apenas LÊ os arquivos dele e não altera as regras de app."),
            hl_text("  Fluxo sugerido: LuLu para controlar apps · pf-tui para controlar destinos."),
        ],
    }
}
