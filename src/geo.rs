// pf-tui — geolocalização OFFLINE de IP → país
//
// Os dados vêm de CSVs públicos (GeoLite2 redistribuído pelo projeto
// ip-location-db). O formato de cada linha é:
//     ip_inicial,ip_final,CC        (ex.: 1.0.1.0,1.0.3.255,CN)
//
// Você baixa/atualiza com o script `update-geoip.sh` (vem no pacote):
//     ./update-geoip.sh
// Se os arquivos não existirem, a coluna País mostra "n/d" e o app funciona
// normalmente (a geolocalização é um EXTRA, nunca obrigatória).
use std::net::IpAddr;
use std::path::PathBuf;

/// Arquivos de dados (raiz quando sudo, usuário caso contrário).
pub fn data_paths() -> Vec<PathBuf> {
    let name4 = "geoip4.csv";
    let name6 = "geoip6.csv";
    if crate::util::uid() == 0 {
        let d = PathBuf::from(crate::install::STORE_DIR);
        return vec![d.join(name4), d.join(name6)];
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    let d = PathBuf::from(format!("{home}/.config/pf-panel"));
    vec![d.join(name4), d.join(name6)]
}

/// Caminho esperado, para mensagens de ajuda.
pub fn primary_path() -> String {
    data_paths()[0].display().to_string()
}

pub struct GeoDb {
    v4: Vec<(u32, u32, String)>,
    v6: Vec<(u128, u128, String)>,
}

/// Carrega os CSVs; devolve None se nenhum existir (coluna País fica "n/d").
pub fn load() -> Option<GeoDb> {
    let paths = data_paths();
    let mut v4 = vec![];
    let mut v6 = vec![];
    if let Ok(s) = std::fs::read_to_string(&paths[0]) {
        for line in s.lines() {
            if let Some(r) = parse_v4(line) {
                v4.push(r);
            }
        }
    }
    if let Ok(s) = std::fs::read_to_string(&paths[1]) {
        for line in s.lines() {
            if let Some(r) = parse_v6(line) {
                v6.push(r);
            }
        }
    }
    if v4.is_empty() && v6.is_empty() {
        return None;
    }
    v4.sort_by_key(|r| r.0);
    v6.sort_by_key(|r| r.0);
    Some(GeoDb { v4, v6 })
}

fn parse_v4(line: &str) -> Option<(u32, u32, String)> {
    let mut it = line.trim().split(',');
    let a = ip4(it.next()?)?;
    let b = ip4(it.next()?)?;
    let cc = it.next()?.trim().to_string();
    if cc.len() == 2 && a <= b {
        Some((a, b, cc.to_uppercase()))
    } else {
        None
    }
}

fn parse_v6(line: &str) -> Option<(u128, u128, String)> {
    let mut it = line.trim().split(',');
    let a = ip6(it.next()?)?;
    let b = ip6(it.next()?)?;
    let cc = it.next()?.trim().to_string();
    if cc.len() == 2 && a <= b {
        Some((a, b, cc.to_uppercase()))
    } else {
        None
    }
}

fn ip4(s: &str) -> Option<u32> {
    match s.trim().parse::<IpAddr>().ok()? {
        IpAddr::V4(v) => Some(u32::from(v)),
        IpAddr::V6(_) => None,
    }
}

fn ip6(s: &str) -> Option<u128> {
    match s.trim().parse::<IpAddr>().ok()? {
        IpAddr::V6(v) => Some(u128::from(v)),
        IpAddr::V4(_) => None,
    }
}

impl GeoDb {
    /// País (código de 2 letras) de um IP; None se fora da base ou IP local.
    pub fn lookup(&self, ip: &str) -> Option<&str> {
        match ip.trim().parse::<IpAddr>().ok()? {
            IpAddr::V4(v) => {
                let n = u32::from(v);
                let idx = self.v4.partition_point(|r| r.0 <= n);
                // o range que CONTÉM n termina em r.1 >= n e começou antes dele
                let i = idx.checked_sub(1)?;
                let r = &self.v4[i];
                if r.1 >= n {
                    Some(&r.2)
                } else {
                    None
                }
            }
            IpAddr::V6(v) => {
                let n = u128::from(v);
                let idx = self.v6.partition_point(|r| r.0 <= n);
                let i = idx.checked_sub(1)?;
                let r = &self.v6[i];
                if r.1 >= n {
                    Some(&r.2)
                } else {
                    None
                }
            }
        }
    }
}

/// Nome do país para os códigos mais comuns; para os demais devolve o próprio código.
pub fn country_name(cc: &str) -> String {
    let name = match cc {
        "BR" => "Brasil",
        "US" => "Estados Unidos",
        "CA" => "Canadá",
        "MX" => "México",
        "AR" => "Argentina",
        "CL" => "Chile",
        "PT" => "Portugal",
        "DE" => "Alemanha",
        "FR" => "França",
        "GB" | "UK" => "Reino Unido",
        "IE" => "Irlanda",
        "NL" => "Países Baixos",
        "ES" => "Espanha",
        "IT" => "Itália",
        "SE" => "Suécia",
        "NO" => "Noruega",
        "FI" => "Finlândia",
        "PL" => "Polônia",
        "CH" => "Suíça",
        "AT" => "Áustria",
        "RU" => "Rússia",
        "UA" => "Ucrânia",
        "CN" => "China",
        "HK" => "Hong Kong",
        "TW" => "Taiwan",
        "JP" => "Japão",
        "KR" => "Coreia do Sul",
        "IN" => "Índia",
        "SG" => "Singapura",
        "AU" => "Austrália",
        "NZ" => "Nova Zelândia",
        "ZA" => "África do Sul",
        "IL" => "Israel",
        "TR" => "Turquia",
        "IR" => "Irã",
        "KP" => "Coreia do Norte",
        "VN" => "Vietnã",
        "TH" => "Tailândia",
        "ID" => "Indonésia",
        "RO" => "Romênia",
        "BG" => "Bulgária",
        "LU" => "Luxemburgo",
        _ => return cc.to_string(),
    };
    name.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> GeoDb {
        let mut d = GeoDb { v4: vec![], v6: vec![] };
        for l in ["1.0.1.0,1.0.3.255,CN", "1.0.4.0,1.0.7.255,AU", "8.8.8.0,8.8.8.255,US"] {
            d.v4.push(parse_v4(l).unwrap());
        }
        d
    }

    #[test]
    fn lookup_v4() {
        let d = db();
        assert_eq!(d.lookup("1.0.2.5"), Some("CN"));
        assert_eq!(d.lookup("1.0.5.1"), Some("AU"));
        assert_eq!(d.lookup("8.8.8.8"), Some("US"));
        assert_eq!(d.lookup("8.8.9.8"), None);
        assert_eq!(d.lookup("192.168.1.1"), None);
    }

    #[test]
    fn lookup_v6() {
        let mut d = GeoDb { v4: vec![], v6: vec![] };
        d.v6.push(parse_v6("2606:2800:0:0:0:0:0:0,2606:2800:ffff:ffff:ffff:ffff:ffff:ffff,US").unwrap());
        assert_eq!(d.lookup("2606:2800:220:1:248:1893:25c8:1946"), Some("US"));
        assert_eq!(d.lookup("2001:db8::1"), None);
    }

    #[test]
    fn nomes_de_pais() {
        assert_eq!(country_name("BR"), "Brasil");
        assert_eq!(country_name("XX"), "XX");
    }
}
