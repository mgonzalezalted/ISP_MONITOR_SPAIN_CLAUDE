#!/usr/bin/env bash
# verify_isp_dns.sh
# ----------------------------------------------------------------------
# Verifica los DNS recursivos públicos de cada operador español.
#
# Uso:
#   ./verify_isp_dns.sh                    # prueba todos
#   ./verify_isp_dns.sh movistar           # solo uno
#   ./verify_isp_dns.sh -v                 # verbose
#
# Requisitos:  dig (paquete dnsutils en Debian/Ubuntu, bind-utils en RHEL).
#
# Por cada IP candidata:
#   1) Comprueba que responde EDNS y devuelve respuesta para www.cnmc.es
#   2) Mide latencia (ms)
#   3) Comprueba que NO es solo autoritativo (que acepta recursión)
#   4) Comprueba que devuelve algo razonable para varios hostnames
#
# Imprime una tabla y una sugerencia de bloque Python listo para pegar
# en connectors/probe.py
# ----------------------------------------------------------------------

set -u

VERBOSE=0
TARGET="${1:-all}"
if [[ "$TARGET" == "-v" ]]; then VERBOSE=1; TARGET="all"; fi

# DNS candidatos por operador (a verificar)
declare -A DNS_CANDIDATES=(
  [movistar]="80.58.61.250 80.58.61.254 80.58.0.33 80.58.32.97"
  [orange]="62.36.225.150 62.37.228.20 62.42.230.24 62.42.63.52"
  [vodafone]="212.166.132.66 212.73.32.67 90.94.65.130"
  [masmovil]="217.76.128.4 217.76.129.4 80.58.61.254"
  [digi]="188.165.20.45 51.158.108.203"
  [euskaltel]="212.55.4.5 212.55.4.6"
)

# Hostnames de prueba
TEST_HOSTS=("www.cnmc.es" "www.google.com" "www.bandaancha.eu")

# Timeouts: dig usa segundos
DIG_TIMEOUT=3
DIG_TRIES=1

# ----------------------------------------------------------------------
check_dig() {
  command -v dig >/dev/null 2>&1 || {
    echo "ERROR: 'dig' no instalado. En Debian/Ubuntu:  sudo apt install dnsutils"
    exit 1
  }
}

# Devuelve: ok|fail latencia_ms n_respuestas
test_dns() {
  local server="$1"
  local host="$2"
  local out
  out=$(dig +tries=$DIG_TRIES +time=$DIG_TIMEOUT +noall +answer +stats \
              "@${server}" "${host}" A 2>/dev/null)
  if [[ -z "$out" ]]; then
    echo "fail 0 0"
    return
  fi
  local ms
  ms=$(echo "$out" | grep -oE 'Query time: [0-9]+ msec' | grep -oE '[0-9]+' | head -1)
  ms=${ms:-0}
  local n
  n=$(echo "$out" | grep -E "^${host}.*\sA\s" | wc -l | tr -d ' ')
  if [[ "$n" -gt 0 ]]; then
    echo "ok $ms $n"
  else
    echo "fail $ms 0"
  fi
}

# Comprueba si el servidor permite recursión (devuelve respuesta para
# un hostname externo). Si solo es autoritativo, no nos sirve como
# DNS recursivo del operador.
test_recursion() {
  local server="$1"
  local out
  out=$(dig +tries=1 +time=$DIG_TIMEOUT +short \
              "@${server}" "www.google.com" A 2>/dev/null)
  [[ -n "$out" ]] && echo "yes" || echo "no"
}

# ----------------------------------------------------------------------
check_dig

declare -A VALID_BY_OP

printf "\n%-12s %-18s %-9s %-7s %-9s %s\n" \
       "Operador" "IP" "Estado" "Latms" "Recursión" "Detalles"
printf "%s\n" "$(printf '%.0s-' {1..78})"

for op in "${!DNS_CANDIDATES[@]}"; do
  if [[ "$TARGET" != "all" && "$TARGET" != "$op" ]]; then continue; fi
  valid_ips=""
  for ip in ${DNS_CANDIDATES[$op]}; do
    ok_all=1
    total_ms=0
    n_tests=0
    detail=""
    for host in "${TEST_HOSTS[@]}"; do
      read status ms n <<< "$(test_dns "$ip" "$host")"
      if [[ "$status" != "ok" ]]; then
        ok_all=0
        detail+="${host}=FAIL "
      else
        total_ms=$((total_ms + ms))
        n_tests=$((n_tests + 1))
        [[ $VERBOSE -eq 1 ]] && detail+="${host}=${ms}ms "
      fi
    done

    recur=$(test_recursion "$ip")
    avg_ms=0
    [[ $n_tests -gt 0 ]] && avg_ms=$((total_ms / n_tests))

    if [[ $ok_all -eq 1 && "$recur" == "yes" ]]; then
      state="OK"
      valid_ips+="$ip "
    elif [[ $ok_all -eq 1 ]]; then
      state="NO-REC"
    else
      state="FAIL"
    fi

    printf "%-12s %-18s %-9s %-7s %-9s %s\n" \
           "$op" "$ip" "$state" "$avg_ms" "$recur" "$detail"
  done
  VALID_BY_OP[$op]="$valid_ips"
done

# ----------------------------------------------------------------------
# Sugerencia de bloque Python listo para pegar
echo ""
echo "# ============================================================"
echo "# Pega este bloque en connectors/probe.py reemplazando ISP_RESOLVERS:"
echo "# ============================================================"
echo "ISP_RESOLVERS = {"
for op in "${!VALID_BY_OP[@]}"; do
  ips="${VALID_BY_OP[$op]}"
  if [[ -z "$ips" ]]; then
    echo "    # $op: ningún DNS válido encontrado, revisar manualmente"
    continue
  fi
  printf '    "%s": [' "$op"
  first=1
  for ip in $ips; do
    if [[ $first -eq 1 ]]; then
      printf '"%s"' "$ip"
      first=0
    else
      printf ', "%s"' "$ip"
    fi
  done
  echo "],"
done
echo "}"
