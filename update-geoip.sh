#!/bin/sh
# pf-tui — atualiza a base OFFLINE de IP→país (geolocalização)
#
# Baixa os CSVs públicos do projeto ip-location-db (dados GeoLite2
# redistribuídos): https://github.com/sapics/ip-location-db
# Formato de cada linha: ip_inicial,ip_final,codigo_do_pais
#
# Uso:
#   ./update-geoip.sh                 # instala para o usuário atual
#   sudo ./update-geoip.sh            # instala para a TUI rodando com sudo
#
# Depois de atualizar, abra a aba 3 (Apps) — a coluna "País" aparece
# sozinha, ou pressione 'g' dentro da aba para recarregar na hora.

set -e

BASE4="https://raw.githubusercontent.com/sapics/ip-location-db/main/geolite2-country/geolite2-country-ipv4.csv"
BASE6="https://raw.githubusercontent.com/sapics/ip-location-db/main/geolite2-country/geolite2-country-ipv6.csv"

if [ "$(id -u)" = "0" ]; then
    DIR="/etc/pf.panel"
else
    DIR="${HOME}/.config/pf-panel"
fi
mkdir -p "$DIR"

echo "== pf-tui update-geoip =="
echo "Destino: $DIR"

fetch () {
    url="$1"; out="$2"
    echo "-- baixando $(basename "$out")..."
    if command -v curl >/dev/null 2>&1; then
        curl -sL -m 300 -o "$out.tmp" "$url"
    else
        wget -q -T 300 -O "$out.tmp" "$url"
    fi
    # valida: primeira linha precisa ter 2 IPs e um código de 2 letras
    if head -1 "$out.tmp" | grep -qE '^[0-9a-fA-F:.]+,[0-9a-fA-F:.]+,[A-Z]{2}$'; then
        mv "$out.tmp" "$out"
        echo "   ok: $(wc -l < "$out" | tr -d ' ') faixas"
    else
        rm -f "$out.tmp"
        echo "   FALHOU (conteúdo inválido) — mantendo base anterior"
        return 1
    fi
}

ok4=0; ok6=0
fetch "$BASE4" "$DIR/geoip4.csv" && ok4=1 || true
fetch "$BASE6" "$DIR/geoip6.csv" && ok6=1 || true

if [ "$ok4" = "1" ] || [ "$ok6" = "1" ]; then
    echo "== pronto: coluna 'País' ativa na aba Apps (tecla 'g' recarrega) =="
else
    echo "== nada foi atualizado — verifique sua internet =="
    exit 1
fi
