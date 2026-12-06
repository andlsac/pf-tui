# pf-tui — painel TUI para administrar o PF do macOS

**Languages / Idiomas / Sprachen:** [🇺🇸 English](README.md) · 🇧🇷 **Português** · [🇩🇪 Deutsch](README.de.md)

`pf-tui` é uma interface gráfica **dentro do terminal** (TUI, feita em Rust com
[ratatui](https://ratatui.rs)) para administrar o firewall **PF** do macOS de
forma visual: você vê o que está bloqueado, se o bloqueio está ativo na tabela,
se é IP ou rede, de qual app/domínio veio — tudo em uma tela só, com busca,
filtro e confirmação para operações destrutivas.

## Destaques

- **Blocklist persistente** na tabela PF `<pfpanel_block>` via `pfctl`, com
  origem de cada entrada (manual, domínio, app), data e **status em tempo
  real** (ativo na tabela / pendente);
- **Persistência no boot**: um LaunchDaemon instalado pelo `--install` (ou pela
  tecla `I`) ativa o firewall e aplica a **blocklist inteira automaticamente
  quando o Mac liga** — os bloqueios sobrevivem ao reboot sem passos manuais
  e sem scripts externos;
- **Instalador de anchor** (`pf-tui --install`) que cria
  `/etc/pf.anchors/pf.panel`, insere no `/etc/pf.conf` (com backup) e recarrega
  o PF — os bloqueios sobrevivem a reinicializações;
- **Aba Apps** (monitor estilo Wiretap): todas as conexões remotas agrupadas
  por processo via `lsof`, com IP de destino, nome do serviço, estado,
  DNS reverso, **país** (geolocalização offline) e avaliação de segurança.
  Bloqueia um IP (`b`), um app inteiro (`B`) ou tudo *exceto* um domínio (`W`);
- **Mapa de conexões** (`M` na aba Apps): árvore estilo Little Snitch —
  **App › domínio › IP** — que abre **toda fechada** (uma linha-resumo por
  app; `Enter` abre) com barras de atividade, status por IP (`✕ bloqueado`
  / `✓ permitido`), marcador de conexão ao vivo (●), alternância
  permitir/bloquear (`x`) e **busca `/` em tempo real**. Junta o snapshot ao
  vivo com o histórico persistente: "o que esse app acessou" sobrevive a
  conexões fechadas e a reinícios;
- **Corte instantâneo**: `k` derruba as conexões *estabelecidas* do IP
  selecionado agora mesmo (`pfctl -k`) — regras do PF só impedem sessões
  *novas*;
- **Laudo completo estilo whois do IP** (`w`): DNS, dono do registro
  (WHOIS/RDAP), faixa de rede, país, contato de abuso e contexto local — veja
  [O laudo `w` (estilo whois)](#4-dns--o-laudo-w-estilo-whois);
- **Aba Logs ao vivo**: bloqueios reais do PF de `/var/log/pflog`, sparkline
  vermelha de bloqueios por janela de tempo e **histórico persistente por
  app** com exportação CSV;
- **Whitelist** (`<pfpanel_allow>`): endereços que *nunca* são bloqueados — as
  regras `pass` vêm antes dos `block` no anchor;
- **Perfis** (`o`): salva/carrega blocklists inteiras como conjuntos "Casa /
  Trabalho / Viagem";
- **Atualizador de blocklist pública** (`U`): baixa o FireHOL `level1` (IPs
  maliciosos conhecidos) com **preview de diferença** — nada é aplicado sem a
  sua confirmação;
- **Snapshot / restaurar** (`S`/`R`): backup e rollback completos da
  configuração inteira do PF + pf-tui;
- **Teste de vazamento DNS** (`L`): mostra os resolvedores configurados no
  sistema e quem está falando na porta 53 agora;
- **Alertas de primeira conexão**: na primeira vez que um app fala com um IP
  que nunca contatou antes, o pf-tui marca (e pode mandar notificação do
  macOS);
- **Tudo explicado dentro do app**: `?`/F1 abre o help completo, `i`/F2 abre o
  glossário da aba atual, e a barra de descrição embaixo das abas diz o que a
  aba faz e quais teclas importam.

## Por que PF + LuLu + Wiretap se complementam

| Camada | Ferramenta | O que bloqueia |
|---|---|---|
| Pacotes (rede) | **PF / pf-tui** | IPs, redes (CIDR), portas — para todo o sistema |
| Socket (aplicação) | **LuLu** | Apps específicos fazendo conexão de saída |
| Observação por processo | **Wiretap / aba Apps do pf-tui** | Mostra qual app conecta a qual IP |

O LuLu **não oferece CLI oficial**, então não é possível (de forma suportada)
escrever regras nele por script. O pf-tui faz a ponte prática: você monitora
as conexões por app (como o Wiretap faz), identifica um destino suspeito e
bloqueia aquele **IP** no PF com uma tecla — o bloqueio vale para todos os
apps da máquina.

## Requisitos

- macOS 13+ (Intel ou Apple Silicon). No Linux a maioria dos comandos degrada
  sem erro, mas a ferramenta é feita para o `pfctl` do macOS;
- Rust stable — `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh`;
- Opcionais (usados quando presentes): `whois`, `host`, `lsof`, `tcpdump`,
  `curl`, `osascript` — todos já vêm no macOS.

## Compilação

```bash
cargo build --release
# binário: target/release/pf-tui
```

## Instalação (persistência dos bloqueios)

```bash
sudo ./target/release/pf-tui --install        # revisa o plano e pergunta [s/N]
sudo ./target/release/pf-tui --install -y     # aplica sem perguntar
```

O instalador:

1. Cria `/etc/pf.anchors/pf.panel` com:
   ```
   table <pfpanel_block> persist
   table <pfpanel_allow> persist
   # WHITELIST — vence os block abaixo (pass antes dos block, com quick)
   pass out log quick to <pfpanel_allow>
   pass in  log quick from <pfpanel_allow>
   # Bloqueia saida/entrada para os IPs da tabela
   block drop out log quick from any to <pfpanel_block>
   block drop in  log quick from <pfpanel_block> to any
   ```
   (ordem das keywords conforme a gramática do pf.conf: direção *antes* de
   `log`); a sintaxe é validada com `pfctl -n -f` **antes** de qualquer
   alteração no `/etc/pf.conf` — se o pfctl rejeitar, nada mais é modificado;
2. Faz backup de `/etc/pf.conf` em `/etc/pf.conf.pf-tui.bak` (só se não
   existir);
3. Insere `load anchor "pf.panel" from "/etc/pf.anchors/pf.panel"` **e**
   a chamada `anchor "pf.panel"` antes do anchor `com.apple` (para os `quick`
   vencerem); as duas linhas são validadas com `pfctl -n -f` antes de tocar
   no `pf.conf` real. Sem a linha de *chamada*, as regras são carregadas mas
   NUNCA avaliadas — corrigido na v0.4.2;
4. Roda `pfctl -f /etc/pf.conf` e `pfctl -e`;
5. Importa os endereços salvos em `/etc/pf.panel/blocklist.json` para a tabela;
6. Instala o **daemon de boot** (LaunchDaemon, veja abaixo) para que tudo
   acima seja reaplicado automaticamente a cada inicialização.

Migração: se você já tinha o anchor antigo (sem whitelist), abrir a v0.3.1+
com `sudo` atualiza o anchor automaticamente (com validação `pfctl -n` antes
de recarregar).

Desinstalação (mantém o arquivo de blocklist): `sudo pf-tui --uninstall`.

## Persistência no boot (bloqueios que sobrevivem ao reboot)

Por padrão, o macOS esquece duas coisas toda vez que liga:

1. o PF volta **desativado** — o estado de ativação (`pfctl -e`) não é salvo;
2. a tabela `<pfpanel_block>` volta **vazia** — o anchor carrega as *regras*,
   mas nada reimporta os endereços salvos.

O pf-tui resolve isso com um daemon de boot. `pf-tui --install` (ou a tecla
`I` no Dashboard) grava `/Library/LaunchDaemons/br.pftui.boot.plist`, que roda
`sudo pf-tui --boot` como root a cada inicialização:

```bash
sudo pf-tui --boot    # manual: ativa o PF + importa blocklist e whitelist em lote
```

A rotina `--boot` carrega as regras, ativa o PF e importa a **blocklist
inteira de uma vez** (`pfctl -T add -f` — um único processo cuida de milhares
de endereços, FireHOL incluída). Um relatório de cada boot é anexado em
`/var/log/pf-tui-boot.log`. Se você tinha um script próprio com `pfctl -E`, o
daemon o substitui — pode remover o script.

O Dashboard mostra o estado da persistência na linha **Boot**:
`automático (daemon)` (verde), `PARCIAL — aperte 'I'` (amarelo, as regras
persistem mas o PF/tabela não armam no boot) ou `ausente — aperte 'I'`
(vermelho).

## Uso

```bash
sudo pf-tui                 # interface completa (pfctl exige root)
pf-tui --store caminho.json # modo demo/sem root: edita blocklist sem aplicar
```

### Teclas globais

| Tecla | Ação |
|---|---|
| `Tab` / `Shift+Tab` | trocar de aba (teclas **1–7** vão direto) |
| `?` ou `F1` | **help completo** (rolável com `j/k`, fecha com Esc) |
| `i` ou `F2` | **glossário da aba atual**: o que cada coluna, estado e termo significa, com exemplos |
| `m` | **pula para a aba 5 Logs** de qualquer aba |
| `v` | **acelera o refresh automático**: 5s → 2s → 1s → 5s (Dashboard, Apps e Logs) |
| `r` | atualizar tudo (PF, estados, regras, apps) |
| `I` (Dashboard) | **instala o daemon de boot**: PF + blocklist automáticos ao ligar |
| `q` (ou `Ctrl+C`) | sair |

### 1 Dashboard

Status do PF (`pfctl -s info`), contadores, exceções e estados ativos
(`pfctl -ss`, auto-refresh), com **dois gráficos**: o **sparkline
"Movimentação"** (cada barra é 1 amostra dos estados ativos; barras subindo de
repente = algo novo começou a falar na rede) e as **barras "Top apps"** (apps
com mais conexões gravadas no histórico). Teclas: `e` liga/desliga o PF,
`f` esvazia a tabela, **`S` cria snapshot** (backup completo),
**`R` restaura** o snapshot mais recente, **`I` instala o daemon de boot**
(persistência), `n` liga/desliga notificações do macOS, `m` pula para os
Logs, `v` acelera as amostras, `j/k` navega nos estados.

### 2 Blocklist

Tabela de entradas. Teclas: `a` adicionar (IP, CIDR ou **domínio** — resolvido
automaticamente), `d` remover, `p` aplicar a entrada à tabela PF, `P` aplicar
todas, `u` retirar só da tabela (mantém no arquivo), `D` re-resolver todos os
domínios salvos, `/` filtrar, `Enter` detalhes (origem, data, tipo, PTR,
país). Recursos extras:

- **`o` perfis** — salva a blocklist atual com um nome (`s`), aplica outro
  perfil (`Enter`, substitui a lista com confirmação), apaga (`x`). Ideal para
  conjuntos "Casa / Trabalho / Viagem";
- **`U` atualizar de fonte pública** — baixa `firehol_level1` (IPs maliciosos
  conhecidos da FireHOL) e abre um **preview**: mostra quantos IPs são novos e
  só aplica depois de você confirmar. Desfaz-se filtrando por
  `list:firehol_level1` e removendo;
- **`x` exceções** — lista/gerencia a whitelist `<pfpanel_allow>`: IPs que
  **nunca** são bloqueados (no anchor as regras `pass` vêm antes dos `block`).

### 3 Apps (monitor estilo Wiretap)

Conexões remotas por processo, com atualização automática (`v` muda o
intervalo: 5s/2s/1s). Colunas: App, PID, **País** (offline), Destino remoto,
**Serviço** (443=https, 53=dns, 5353=mdns…), Estado, **Nome (PTR)**,
Avaliação, W (marca exceção). A coluna **Avaliação mostra primeiro o que VOCÊ
decidiu**: depois de apertar `b`, a linha vira **"bloqueado" em vermelho** (e o
título conta quantas há); "pendente" = salvo sem aplicar; "exceção" =
whitelist. CIDR conta: `8.8.8.0/24` na lista já marca a conexão para `8.8.8.8`.
O resto é heurística de porta (normal/atenção). Teclas:

- `b` bloqueia o IP do destino selecionado (origem: `app:NomeDoApp`);
- `B` bloqueia **todos** os IPs de destino do app (ignora LAN);
- **`W` bloqueia o app inteiro EXCETO o IP selecionado** — o IP escolhido vira
  exceção (whitelist). Uso típico: bloquear telemetria de um app que usa CDN
  mantendo o domínio do serviço;
- **`k` derruba as conexões ATIVAS** com o IP selecionado (`pfctl -k`): o PF
  bloqueia sessões **novas**; o `k` mata as que já estavam abertas (os dois
  sentidos). Combine `b` + `k` para um bloqueio imediato e completo;
- **`p` PAUSA o ao vivo** — a lista congela (nada se atualiza nem reordena)
  enquanto você seleciona a linha pra agir; `p` de novo retoma;
- **`d`/`Enter` abre o PAINEL do IP com diálogo de comando**: todas as
  informações (PTR, país, serviço, situação de bloqueio) e embaixo uma barra
  onde você DIGITA a ação e Enter executa — sem decorar tecla:
  `bloquear` · `desbloquear` (só tira da tabela) · `remover` (apaga da
  blocklist E desbloqueia) · `exceção` (nunca mais bloqueado). Acento é
  opcional e prefixo basta (`des` + Enter já desbloqueia);
- **`w` abre o LAUDO WHOIS do IP** (igual ao da aba DNS, já com o IP da
  conexão selecionada);
- `g` recarrega a base de países; navegação: `j`/`↓` baixo, `↑`/`h` cima
  (`k` agora é derrubar conexão).

**Mapa de conexões (`M`)** — aperte `M` e a lista vira uma árvore que abre
**toda FECHADA**: cada app é uma linha-resumo; `Enter` abre.

```text
▸ Safari        14 ██████████████  14 conexões · 5 destino(s) · 3 ao vivo · US,BR,DE · /Applications/Safari.app/…/Safari
▸ mDNSResponder  6 ██████          6 conexões · 2 destino(s) · 6 ao vivo
▸ Droppy         2 ████            2 conexões · 1 destino(s)
```

`Enter` num app revela os destinos (agrupados pelo domínio registrável do DNS
reverso), e `Enter` num domínio revela os IPs individuais. Cada linha de IP
mostra tudo de uma vez — **IP + nome resolvido (PTR) + porta/serviço + país +
última vez**, com ● *ao vivo* quando o app está falando com ele agora:

```text
▾ Safari        14 …
  ▾ apple.com    9 ██████  9 conexões · 2 IP(s)
      17.253.144.10 (time.apple.com)  6 ████  :443 (https) · última 10:00 · US · ao vivo
      17.57.144.10    3 ███   :123 (ntp) · última 09:41 · US
```

**Busca: `/`** filtra a árvore inteira em tempo real enquanto você digita — por
nome do app, IP, domínio, código de país ou serviço. Durante a busca a árvore
abre inteira e o nó App pai de cada resultado é mantido ("12 de 47 linhas" no
título); `Enter` fixa o filtro, `Esc` limpa e fecha a busca. `A` expande tudo,
`a` recolhe de volta a uma linha por app, `←`/`→` recolhem/abrem o nó
selecionado. `B` e `W` continuam enxergando todos os IPs do app mesmo fechado.

A árvore junta o snapshot **ao vivo** (● *ao vivo*) com o **histórico
persistente** (`history.jsonl`) — continua crescendo mesmo para conexões que
já fecharam. Cada linha de IP mostra a decisão tomada: **✕ bloqueado** (a
entrada na tabela — CIDR conta), **✓ permitido** ou neutro; o título do mapa
conta quantos estão bloqueados. Numa linha de IP:

- `b`/`B`/`W`/`k`/`d`/`w` funcionam igual na lista (`B`/`W` enxergam todos
  os IPs do app mesmo com a árvore fechada);
- **`u` desbloqueia** o IP (tira SÓ da tabela do PF; continua salvo na
  blocklist — `D` apaga de vez);
- **`D` remove de vez**: sai da blocklist E da tabela (o "desfazer" completo
  de um `b`);
- **`Enter`/`d` abre o painel do IP com o diálogo de comando** — digite
  `bloquear`/`desbloquear`/`remover`/`exceção` e Enter executa;
- `x` alterna **permitir (whitelist) ↔ desbloquear** como nos interruptores
  do Little Snitch;
- **`p` pausa o ao vivo** (a árvore congela pra você selecionar com calma).

Limites honestos: os contadores contam *conexões observadas*, não
pacotes/bytes; e o agrupamento por domínio depende de DNS reverso — IP sem
registro PTR cai em "(sem nome)".

**Geolocalização (coluna País)** — totalmente offline. Execute uma vez:

```bash
./update-geoip.sh            # usuário: grava em ~/.config/pf-panel/
sudo ./update-geoip.sh       # root: grava em /etc/pf.panel/
```

Os CSVs (GeoLite2 redistribuído pelo projeto
[ip-location-db](https://github.com/sapics/ip-location-db)) contêm ~368 mil
faixas IPv4 + IPv6. Sem a base, a coluna mostra `—` e tudo continua
funcionando.

### 4 DNS e o laudo `w` (estilo whois)

Digite um domínio ou IP e `Enter`: mostra A/AAAA + PTR; `↑/↓` seleciona,
`b` bloqueia o IP selecionado, `Esc` limpa.

**`w` abre o LAUDO completo (estilo whois)** — tudo que dá para descobrir
sobre o IP de uma vez, num popup rolável (`j/k` ou `PgUp/PgDn`):

1. **Contexto local**: se o IP já está na sua blocklist, se está na whitelist
   e se tem conexões ATIVAS agora (`k` derruba);
2. **DNS do IP**: PTR (nome reverso);
3. **País** (base offline do update-geoip.sh);
4. **WHOIS/RDAP (dono do registro)**: Organização (`GOOGLE`, `Cloudflare`…),
   faixa `NetRange`/`CIDR` (para bloquear a rede inteira na aba 2), país do
   registro, **e-mail de abuso** (para DENUNCIAR o IP), datas de registro.
   Usa o comando nativo `whois` do macOS; se ele falhar, cai para **RDAP**
   (protocolo JSON oficial via HTTPS) — sempre há uma segunda chance;
5. **Guia de uso**: IP privado não vai para blocklist; CIDR bloqueia rede
   inteira; abuso é para denúncia.

Domínio no lugar de IP? O laudo resolve o domínio primeiro e detalha o
primeiro IP dele. IPs privados (10.x, 192.168.x, 127.x) são avisados e não
gastam consulta.

**`L` abre o teste de vazamento DNS**: (1) resolvedores configurados no
sistema (`scutil --dns`) — se aparecer um que você não configurou, é
vazamento; (2) quem fala porta 53 agora; (3) nota importante: o PF bloqueia
conexões, não consultas DNS — para bloquear a resolução, use um resolvedor com
filtro (NextDNS/Pi-hole) em conjunto.

### 5 Logs

Três partes:

- **Sparkline vermelho (topo)**: eventos de bloqueio por janela de tempo —
  barra subindo = o PF está derrubando pacotes agora (`v` muda a janela);
- **Log do PF (pflog)**: os bloqueios **REAIS** que suas regras aplicaram,
  lidos de `/var/log/pflog` via tcpdump (exige sudo + PF ativo). Mostra a
  diferença entre "a regra existe" e "a regra atirou em alguém";
- **Histórico por app**: tudo que a aba Apps observou, **gravado em arquivo**
  (`history.jsonl`, últimas 5000 linhas) — responde "quem esse app acessou"
  mesmo depois de a conexão fechar e sumir do lsof. `*` (amarelo) marca a
  **primeira vez** de cada app→IP (alerta de primeira conexão). **`E` exporta
  tudo para CSV** em `~/pf-tui-historico-<data>.csv`.

### 6 Regras

Saída de `pfctl -sr` com rolagem (`j/k`, `PgUp/PgDn`), com explicação da
sintaxe no glossário (incluindo a whitelist).

### 7 LuLu

Detecção do app e lista dos arquivos de regras/estado (somente leitura) +
explicação da integração.

### Ciclo de vida de uma entrada

- Ao adicionar: salva no JSON **e** tenta aplicar na tabela imediatamente;
- Status **ativo** = presente na tabela `<pfpanel_block>` agora;
- Status **pendente** = salvo no arquivo mas não aplicado — `p`/`P` aplica;
- Status **exceção** = está na whitelist `<pfpanel_allow>` (nunca bloqueado);
- Sem o anchor instalado, a tabela é volátil. Instale o anchor para
  persistência real.

## Modelo de segurança ("o que essa ferramenta pode fazer com meu sistema?")

- **Toda manipulação do PF passa pelo `pfctl`** — nenhum acesso direto ao
  kernel, nenhum código de filtragem de pacotes próprio;
- **Validado antes de aplicar**: qualquer mudança no `/etc/pf.conf` é antes
  conferida com `pfctl -n -f` (dry-run). Erro de sintaxe aborta a mudança —
  nada fica escrito pela metade;
- **Backup primeiro**: `/etc/pf.conf` é copiado antes da primeira edição; os
  snapshots (`S`) agrupam tabelas, regras e anchor para rollback completo
  (`R`);
- **Operações destrutivas sempre pedem confirmação**: remover entradas,
  esvaziar a tabela, desligar o firewall e restaurar snapshot mostram um
  diálogo de confirmação;
- **Blocklists públicas têm preview**: o download do FireHOL aparece como
  diferença (quantos IPs novos) e só entra na sua tabela após confirmação
  explícita;
- **Sem telemetria, sem chamadas de rede por conta própria** — exceto quando
  você dispara explicitamente (atualização FireHOL, laudo WHOIS/RDAP, script
  de base de países);
- **Root só onde precisa**: sem sudo a UI continua rodando (editar blocklist
  funciona) e as operações read-only do PF mostram o erro de permissão
  claramente, em vez de falhar em silêncio.

## Notas técnicas

- DNS usa o comando `host` nativo do macOS; consultas rodam em thread
  separada com canal `mpsc` — a UI nunca trava durante uma resolução;
- O log do pflog e o stream ao vivo usam o tcpdump nativo do macOS;
- Notificações usam `osascript` (`display notification`), apenas quando
  ligadas;
- A blocklist pública é baixada com `curl` em thread separada; nada é
  aplicado sem confirmação no preview;
- Tudo vira um binário Rust estático; o estado fica em `/etc/pf.panel/`
  (root) ou `~/.config/pf-panel/` (modo demo).

## Limitações conhecidas

- `pfctl -s info`/`-ss`/pflog exigem root; sem ele a ferramenta opera em modo
  somente-blocklist;
- A aba Apps mostra conexões com destino remoto (descarta LISTEN/UDP sem
  endpoint remoto);
- A integração com o LuLu é apenas leitura (sem CLI oficial do LuLu);
- O PF não bloqueia por processo — bloquear um "app" significa bloquear os
  IPs dele (o `W` permite manter exceções dentro disso);
- Geolocalização é em nível de país (redistribuição GeoLite2), não de cidade.

## Problemas comuns

| Sintoma | O que verificar |
|---|---|
| Uma tecla "não faz nada" | O header mostra a versão rodando (`pf-tui v0.4.3`). Confirme que o binário executado é o recém-compilado. |
| Erros de permissão em tudo | Rode com `sudo` — o pfctl exige root. |
| Bloqueios somem após reiniciar | Rode `sudo pf-tui --install` uma vez (instala o daemon de boot) ou aperte `I` no Dashboard; confira `/var/log/pf-tui-boot.log`. |
| Coluna País mostra `—` | Rode `./update-geoip.sh` uma vez e aperte `g` na aba Apps. |
| Aba Apps vazia | O lsof não achou conexões remotas; gere tráfego e aperte `r`. |
| Aba Logs vazia | Exige sudo, PF ativo e pelo menos um evento de bloqueio logado. |

## Releases

Todas as mudanças estão no [CHANGELOG.md](CHANGELOG.md). Resumo:

- **v0.4.1** — revisão do mapa: a árvore agora abre **toda fechada** (uma
  linha-resumo por app — conexões, destinos, ao vivo, países e caminho do
  executável; `Enter` abre), **busca `/`** filtra a árvore em tempo real por
  app/IP/domínio/país/serviço, e cada linha de IP mostra tudo: IP + nome
  resolvido + porta/serviço + país + última vez. O popup de detalhes
  (`Enter` na lista) agora mostra o **caminho do executável**.
- **v0.4.0** — mapa de conexões (`M` na aba Apps): árvore estilo Little
  Snitch App › domínio › IP com barras de atividade, alternância
  permitir/bloquear por IP e marcador ao vivo, juntando o snapshot vivo com o
  histórico persistente.
- **v0.3.3** — persistência no boot: LaunchDaemon + `pf-tui --boot` ativam o
  firewall e aplicam a blocklist inteira automaticamente a cada inicialização;
  linha "Boot" no Dashboard + tecla `I` para instalar/reparar; auto-aplicar
  ao abrir a TUI.
- **v0.3.2** — laudo estilo WHOIS do IP (`w`): DNS + dono do registro +
  contato de abuso + contexto local num único popup rolável; todos os popups
  de informação rolam.
- **v0.3.1** — layout refeito, mais espaçado; sparkline de movimentação +
  gráfico de top apps; `m` pula para os Logs; `v` acelera o refresh
  (5s/2s/1s); anchor atualizado com suporte à whitelist.
- **v0.3.0** — derrubar conexões (`k`), nomes de serviço, coluna de país
  offline, aba Logs com histórico persistente + exportação CSV,
  snapshot/restaurar, whitelist, perfis, atualizador FireHOL com preview,
  alertas de primeira conexão, teste de vazamento DNS.
- **v0.2.x** — aba Apps com avaliações, DNS direto/reverso rotulado,
  glossários por aba, help completo, avisos contextuais.
- **v0.1.x** — versão inicial: blocklist persistente, instalador de anchor,
  Dashboard, aba DNS, confirmações.

## Estrutura do código

```
src/
  main.rs      CLI (--install/--uninstall/--store) e setup do terminal
  app.rs       estado, teclas, ações (pontos de extensão)
  ui.rs        renderização ratatui (7 abas + popups + help/glossário)
  pf.rs        wrappers pfctl (tabelas block/allow, kill, estados, regras)
  blocklist.rs store JSON persistente das entradas
  apps.rs      snapshot de conexões por processo (lsof) + serviços por porta
  lookup.rs    DNS forward/reverso via `host` + resolvers do sistema
  geo.rs       geolocalização offline IP→país (CSVs do update-geoip.sh)
  whois.rs     laudo profundo WHOIS/RDAP do IP (`w`)
  logs.rs      pflog: snapshot + stream ao vivo via tcpdump
  history.rs   histórico JSONL, known.json (alertas), exportação CSV, config
  profiles.rs  perfis de blocklist (profiles.json)
  backup.rs    snapshot/restore completo (S/R do Dashboard)
  boot.rs      persistência no boot: LaunchDaemon + --boot (ativa PF + importa tabelas)
  lulu.rs      detecção e leitura dos arquivos do LuLu
  install.rs   anchor v2 + pf.conf + importação + migração automática
  util.rs      helpers (executar comandos, validar IP/CIDR)
update-geoip.sh  baixa/atualiza a base offline de países
```

## Licença

[MIT](LICENSE) — use, estude, distribua. Fornecido como está, sem garantia de
nenhum tipo.
