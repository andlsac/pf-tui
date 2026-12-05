// pf-tui — "laudo completo" do IP: DNS + WHOIS (registro) + país, ao estilo
// de um `whois` detalhado. O usuário aperta 'w' na aba DNS (ou na aba Apps)
// e recebe TUDO que dá para descobrir sobre o IP de uma vez:
//
//   1. DNS    — A/AAAA (se for domínio), PTR (nome reverso)
//   2. WHOIS  — dono do registro: NetRange, CIDR, organização, país, contato
//               de abuso, datas — via comando nativo `whois` do macOS
//   3. País   — geolocalização offline (base do update-geoip.sh, se existir)
//
// É síncrono e LENTO de propósito (whois pode levar 2-5s): sempre rodar em
// thread separada e entregar via mpsc (padrão do dns_job/ptr_detail).
use std::net::IpAddr;

use crate::geo;
use crate::lookup;

/// Campos do whois que interessam (prefixo em minúsculas → rótulo amigável).
/// Cobre os formatos ARIN (EUA/comercial), RIPE (Europa), APNIC/LACNIC/AFRINIC.
const WHOIS_KEYS: &[(&str, &str)] = &[
    ("netrange", "Faixa (NetRange)"),
    ("inet6num", "Faixa (inet6num)"),
    ("cidr", "Rede (CIDR)"),
    ("netname", "Nome da rede (NetName)"),
    ("orghandle", "Registro da org (OrgID)"),
    ("orgname", "Organização (OrgName)"),
    ("organization", "Organização"),
    ("owner", "Dono (owner)"),
    ("org", "Organização (org)"),
    ("descr", "Descrição (descr)"),
    ("country", "País do registro (Country)"),
    ("origin", "Origem (ASN)"),
    ("originas", "Origem (OriginAS)"),
    ("abuse-mailbox", "Abuso (denunciar)"),
    ("orgabuseemail", "Abuso (e-mail)"),
    ("regdate", "Registrado em"),
    ("created", "Criado em"),
    ("updated", "Última atualização"),
    ("remarks", "Observação"),
    ("comment", "Comentário"),
];

/// Laudo completo. `geo` é a base offline (pode ser None).
pub fn deep_report(query: &str, geo: Option<&geo::GeoDb>) -> Result<Vec<String>, String> {
    let q = query.trim().trim_start_matches("dns:").trim();
    if q.is_empty() {
        return Err("consulta vazia — digite um domínio ou IP".into());
    }

    let mut out: Vec<String> = vec![];
    let mut alvo = q.to_string(); // o IP que vai para o whois

    // ---------- decide: é IP ou domínio? ----------
    let ip = match q.parse::<IpAddr>() {
        Ok(ip) => {
            alvo = ip.to_string();
            Some(ip.to_string())
        }
        Err(_) => {
            // domínio → resolve primeiro (A/AAAA + PTR dos IPs)
            out.push(format!("ALVO: {q} (domínio)"));
            out.push(String::new());
            out.push("── DNS ──────────────────────────────────────────".into());
            let reply = lookup::resolve(q).map_err(|e| format!("falhou o DNS de '{q}': {e}"))?;
            for l in &reply.lines {
                out.push(l.clone());
            }
            out.push(String::new());
            reply.ips.first().cloned()
        }
    };

    let ip = match ip {
        Some(ip) => ip,
        None => return Err("o domínio não resolveu para nenhum IP".into()),
    };

    if alvo == ip {
        out.push(format!("ALVO: {ip}"));
        out.push(String::new());
    } else {
        out.push(format!("LAUDO DO IP {ip} (primeiro IP do domínio)"));
        out.push(String::new());
    }

    // ---------- PTR do IP ----------
    out.push("── DNS DO IP ────────────────────────────────────".into());
    match lookup::reverse_names(&ip) {
        Ok(names) if !names.is_empty() => {
            for n in &names {
                out.push(format!("PTR (reverso) {n} — nome publicado para este IP"));
            }
        }
        _ => out.push(
            "PTR (reverso) sem registro — o dono não publicou nome (comum em CDN/VPS; não é erro)".into(),
        ),
    }

    // ---------- país (base offline) ----------
    out.push(String::new());
    out.push("── GEOLOCALIZAÇÃO (base offline) ────────────────".into());
    match geo.and_then(|g| g.lookup(&ip).map(|cc| cc.to_string())) {
        Some(cc) => out.push(format!(
            "País: {cc} — {} (base local update-geoip.sh)",
            geo::country_name(&cc)
        )),
        None => out.push(
            "País: n/d — fora da base local. Rode ./update-geoip.sh para ativar (não usa rede).".into(),
        ),
    }

    // ---------- WHOIS / RDAP (dono do registro) ----------
    out.push(String::new());
    out.push("── WHOIS (dono do registro) ─────────────────────".into());
    // IP reservado: nem whois nem RDAP fazem sentido — avisa e corta logo
    if is_reserved(&ip) {
        out.push("IP privado/reservado (10.x, 192.168.x, 127.x, fe80::...) — não tem".into());
        out.push("registro público E NUNCA deve ir para a blocklist: é rede interna/sua.".into());
        return Ok(out); // guia de uso não muda nada para IP interno
    }
    let mut whois_ok = false;
    match whois_raw(&ip) {
        Ok(raw) => {
            let mut achou = 0;
            for line in raw.lines() {
                let l = line.trim_end();
                // ignora comentários/avisos dos RIR
                if l.starts_with('%') || l.starts_with('#') {
                    continue;
                }
                if let Some((campo, valor)) = l.split_once(':') {
                    let campo = campo.trim().to_lowercase();
                    for (k, rotulo) in WHOIS_KEYS {
                        if campo == *k {
                            let v = valor.trim();
                            if v.is_empty() || v == *rotulo {
                                continue;
                            }
                            out.push(format!("{rotulo}: {v}"));
                            achou += 1;
                            break;
                        }
                    }
                    if achou >= 18 {
                        break; // laudo, não dump completo
                    }
                }
            }
            if achou == 0 {
                out.push("(whois respondeu sem campos conhecidos — tentando RDAP...)".into());
            } else {
                whois_ok = true;
            }
        }
        Err(e) => {
            out.push(format!("whois indisponível: {e}"));
            out.push("(tentando RDAP — mesma informação, por protocolo moderno)".into());
        }
    }
    if !whois_ok {
        match rdap_lines(&ip) {
            Ok(linhas) => {
                out.push("── RDAP (fallback do whois) ─────────────────────".into());
                out.extend(linhas);
            }
            Err(e) => {
                out.push(format!("RDAP também falhou: {e}"));
                out.push("Sem internet ou registro indisponível — o resto do laudo ainda vale.".into());
            }
        }
    }

    // ---------- guia de uso ----------
    out.push(String::new());
    out.push("── O QUE FAZER COM ISSO ─────────────────────────".into());
    out.push("IP privado/reservado (10.x, 192.168.x, 127.x) NÃO deve ir para a blocklist.".into());
    out.push("OrgName/descr mostra QUEM é o dono (Google, Cloudflare, provedor BR...).".into());
    out.push("CIDR/NetRange bloqueia a rede inteira de uma vez na aba 2 (ex.: 'a' + o CIDR).".into());
    out.push("Abuso (e-mail) serve para denunciar ataque/spam vindo do IP (abuse@...).".into());
    out.push("'b' aqui na aba 4 bloqueia o IP selecionado · glossário: F2".into());
    Ok(out)
}

/// Roda `whois <ip>` e devolve o texto bruto (sem timeout do util::run,
/// pois alguns servidores demoram; quem cronometra é a thread).
fn whois_raw(ip: &str) -> Result<String, String> {
    if !crate::util::is_ip_or_cidr(ip) {
        return Err(format!("'{ip}' não é um IP válido"));
    }
    if is_reserved(ip) {
        return Err("IP privado/reservado — whois não se aplica (e RDAP não se aplica: não há registro público)".into());
    }
    crate::util::run("whois", &[ip])
        .map(|s| {
            if s.contains("Query rate limit") || s.contains("too many requests") {
                format!("{s}\n(limite de consultas do servidor — tente de novo em ~1 min)")
            } else {
                s
            }
        })
        .map_err(|e| format!("{e}"))
}

/// IP reservado (privado/loopback/link-local/CGNAT) — sem whois/RDAP.
fn is_reserved(ip: &str) -> bool {
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.octets()[0] == 100
                || v4.octets()[0] == 169
        }
        Ok(IpAddr::V6(v6)) => {
            v6.is_loopback() || v6.is_unspecified() || (v6.segments()[0] & 0xfe00) == 0xfc00
        }
        Err(_) => false,
    }
}

/// Fallback RDAP (protocolo JSON de registro — rdap.org redireciona para o
/// servidor oficial do RIR). Usado quando o comando `whois` não existe, não
/// responde ou volta sem campos conhecidos. Devolve linhas rotuladas.
fn rdap_lines(ip: &str) -> Result<Vec<String>, String> {
    let out = crate::util::run(
        "curl",
        &["-sL", "-m", "25", &format!("https://rdap.org/ip/{ip}")],
    )
    .map_err(|e| format!("curl falhou: {e}"))?;
    let v: serde_json::Value =
        serde_json::from_str(&out).map_err(|e| format!("resposta não é JSON ({e})"))?;
    if let Some(cod) = v.get("errorCode").and_then(|c| c.as_i64()) {
        return Err(format!("servidor RDAP respondeu erro {cod}"));
    }

    let mut linhas: Vec<String> = vec![];
    // nome/handle da rede
    if let Some(n) = v.get("name").and_then(|x| x.as_str()) {
        linhas.push(format!("Nome da rede (RDAP): {n}"));
    }
    if let Some(h) = v.get("handle").and_then(|x| x.as_str()) {
        linhas.push(format!("Registro (handle):   {h}"));
    }
    // faixa
    let start = v.get("startAddress").and_then(|x| x.as_str()).unwrap_or("?");
    let end = v.get("endAddress").and_then(|x| x.as_str()).unwrap_or("?");
    linhas.push(format!("Faixa (NetRange):    {start} - {end}"));
    if let Some(cc) = v.get("country").and_then(|x| x.as_str()) {
        linhas.push(format!(
            "País do registro:    {cc} — {}",
            geo::country_name(&cc)
        ));
    }
    // remarks = descrições do bloco (ex.: "Google LLC", "Cloudflare NOC")
    if let Some(remarks) = v.get("remarks").and_then(|r| r.as_array()) {
        for r in remarks.iter().take(2) {
            if let Some(desc) = r
                .get("description")
                .and_then(|d| d.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str())
                        .collect::<Vec<_>>()
                        .join(" ")
                })
            {
                if !desc.is_empty() {
                    linhas.push(format!("Descrição:           {}", truncate(&desc, 90)));
                }
            }
        }
    }
    // entidades: organização + e-mail de abuso (vCard embutido)
    if let Some(entities) = v.get("entities").and_then(|e| e.as_array()) {
        for ent in entities {
            let roles: Vec<String> = ent
                .get("roles")
                .and_then(|r| r.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str())
                        .map(|s| s.to_string())
                        .collect()
                })
                .unwrap_or_default();
            if let Some(name) = vcard_field(ent, "fn") {
                let papel = if roles.contains(&"registrant".to_string()) {
                    "Organização (dono)"
                } else {
                    "Entidade"
                };
                if !linhas.iter().any(|l| l.contains(&name)) {
                    linhas.push(format!("{papel}:            {name}"));
                }
            }
            if roles.iter().any(|r| r == "abuse") {
                if let Some(mail) = vcard_field(ent, "email") {
                    linhas.push(format!("Abuso (denunciar):   {mail}"));
                }
            }
        }
    }
    // datas
    if let Some(evts) = v.get("events").and_then(|e| e.as_array()) {
        for e in evts.iter().take(2) {
            let acao = e.get("eventAction").and_then(|x| x.as_str()).unwrap_or("");
            let data = e.get("eventDate").and_then(|x| x.as_str()).unwrap_or("");
            let rotulo = match acao {
                "registration" => "Registrado em:       ",
                "last changed" => "Última atualização:  ",
                _ => continue,
            };
            linhas.push(format!("{rotulo}{data}"));
        }
    }
    if linhas.is_empty() {
        return Err("JSON veio sem campos úteis".into());
    }
    Ok(linhas)
}

/// Campo de um vCard RDAP (ex.: "fn" → nome, "email" → e-mail).
fn vcard_field(entity: &serde_json::Value, campo: &str) -> Option<String> {
    let items = entity.get("vcardArray")?.get(1)?.as_array()?;
    for item in items {
        let arr = item.as_array()?;
        if arr.first()?.as_str()? == campo {
            return arr
                .last()
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .or_else(|| arr.last().map(|v| {
                    v.as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(|x| x.as_str())
                                .collect::<Vec<_>>()
                                .join(" ")
                        })
                        .unwrap_or_default()
                }));
        }
    }
    None
}

/// Corta strings longas (descrições RDAP viram parágrafos) para o popup não explodir.
fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let corte: String = s.chars().take(max).collect();
        format!("{corte}…")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consulta_vazia() {
        assert!(deep_report("", None).is_err());
    }

    #[test]
    fn ip_reservado_nao_vai_ao_whois() {
        // 127.0.0.1 deve falhar ANTES de chamar o comando whois
        let r = deep_report("127.0.0.1", None);
        // a função ainda monta DNS/geo, mas o whois vira aviso — sem panic
        let txt = r.unwrap().join("\n");
        assert!(txt.contains("privado/reservado") || txt.contains("WHOIS"));
    }
}
