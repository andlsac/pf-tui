// pf-tui — log de bloqueios REAIS do PF (pflog) e stream ao vivo
//
// O PF registra os pacotes que as regras `block ... log` descartam em
// /var/log/pflog (binário). Para ler em texto usamos o tcpdump nativo do macOS:
//   snapshot: tcpdump -n -e -tttt -q -r /var/log/pflog   (sem rede, lê o arquivo)
//   ao vivo:  tcpdump -n -e -q -i pflog0                 (segue em tempo real)
// Ambos exigem root (rode com `sudo pf-tui`). Sem permissão, a aba mostra a
// explicação e continua funcionando (histórico de apps continua disponível).
use std::sync::mpsc::{channel, Receiver};
use std::thread;

/// Uma ocorrência de log do PF, parseada o melhor possível.
#[derive(Clone, Debug)]
pub struct LogRow {
    pub raw: String,
    pub action: String, // "block", "pass" ou "?"
    pub dir: String,    // "in", "out" ou ""
}

/// Tenta interpretar uma linha do tcpdump/pflog.
pub fn parse_line(line: &str) -> LogRow {
    let l = line.trim();
    let action = if l.contains(" block ") || l.contains(": block ") || l.contains("): block") {
        "block"
    } else if l.contains(" pass ") || l.contains(": pass ") || l.contains("): pass") {
        "pass"
    } else {
        "?"
    };
    let dir = if l.contains(" out on ") {
        "out"
    } else if l.contains(" in on ") {
        "in"
    } else {
        ""
    };
    LogRow { raw: l.to_string(), action: action.to_string(), dir: dir.to_string() }
}

/// Leitura pontual do arquivo /var/log/pflog (últimas linhas). Root é preciso.
/// (sem "2>/dev/null": isso era passado como ARGUMENTO ao tcpdump, que
/// interpretava como um filtro de captura inválido e falhava sempre)
pub fn snapshot() -> Result<Vec<LogRow>, String> {
    let out = crate::util::run("tcpdump", &["-n", "-e", "-tttt", "-q", "-r", "/var/log/pflog"])
        .map_err(|e| e.to_string())?;
    Ok(out.lines().rev().take(200).map(parse_line).collect())
}

/// Inicia o stream ao vivo do pflog0 (se disponível). Devolve o receptor ou a explicação.
/// Cada linha do tcpdump chega parseada. O thread morre junto com o tcpdump;
/// a UI oferece 'r' para religar quando percebe que o canal esvaziou.
pub fn spawn_stream() -> Result<Receiver<LogRow>, String> {
    let (tx, rx) = channel();
    thread::Builder::new()
        .name("pflog".into())
        .spawn(move || {
            let child = std::process::Command::new("tcpdump")
                .args(["-n", "-e", "-q", "-i", "pflog0", "-l"])
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .spawn();
            let mut child = match child {
                Ok(c) => c,
                Err(_) => return,
            };
            if let Some(out) = child.stdout.take() {
                use std::io::BufRead;
                let reader = std::io::BufReader::new(out);
                for line in reader.lines().flatten() {
                    if tx.send(parse_line(&line)).is_err() {
                        break;
                    }
                }
            }
            let _ = child.kill();
        })
        .map_err(|e| e.to_string())?;
    Ok(rx)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parseia_linhas_do_pflog() {
        let l = "2026-12-04 10:00:00.123456 rule 3/0(match): block out on en0: 192.168.1.5.52300 > 17.249.0.1.443: tcp 20";
        let r = parse_line(l);
        assert_eq!(r.action, "block");
        assert_eq!(r.dir, "out");
        let l2 = "2026-12-04 10:00:01.000000 rule 5/0(match): pass in on en0: 1.1.1.1.443 > 192.168.1.5.50000: tcp 80";
        let r2 = parse_line(l2);
        assert_eq!(r2.action, "pass");
        assert_eq!(r2.dir, "in");
    }
}
