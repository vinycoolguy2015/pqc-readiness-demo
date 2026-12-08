#!/usr/bin/env bash
# HTTP-level check through every public endpoint with 3 client profiles. Run before and after fix.sh, then diff.
#   ./connectivity.sh LABEL [all|lb|api] ;
#   ./connectivity.sh before ; ./fix.sh tier2 ; ./connectivity.sh after ; diff results-before.txt results-after.txt
source "$(dirname "$0")/lib.sh"
[[ -e $STATE ]] || die "no $STATE; run ./setup.sh first"
LABEL="${1:-run}"
ONLY="${2:-all}"   # all | lb | api  (use "api" from CloudShell: the LB security group only admits your own IP)
# macOS system curl lacks --tlsv1.3 (exit 4); prefer Homebrew curl: brew install curl
CURL="${CURL:-$(command -v /opt/homebrew/opt/curl/bin/curl || command -v curl)}"
echo "using $("$CURL" --version | head -1)"

cc() { local c rc   # curl exit codes: 4 option unsupported by this curl build, 35 handshake failure, 6/7 DNS/connect
  c=$("$CURL" -ksS -m 10 -o /dev/null -w '%{http_code}' "$@" 2>/dev/null) && rc=0 || rc=$?   # -k: self-signed cert
  [[ $c == 200 ]] && echo 200 || echo "FAIL($c,rc=$rc)"; }
check() { # name url [extra curl args]
  printf '%-18s %-18s %-18s %-18s\n' "$1" "$(cc "${@:3}" "$2")" \
    "$(cc --tlsv1.2 --tls-max 1.2 "${@:3}" "$2")" "$(cc --tlsv1.3 "${@:3}" "$2")"
}
main() {
  printf '%-18s %-18s %-18s %-18s\n' RESOURCE default tls1.2-only tls1.3-only
  [[ $ONLY == api ]] || while IFS=$'\t' read -r _ name arn _; do
    h=$(listener_host "$arn"); check "${name#$P-}" "https://$h/"
  done < <(rows listener)
  [[ $ONLY == lb ]] || while IFS=$'\t' read -r _ d _ _; do
    read -r st h < <(aws apigateway get-domain-name --domain-name "$d" --query '[domainNameStatus,regionalDomainName]' --output text)
    [[ $st == AVAILABLE ]] || { printf '%-18s %s\n' "api:${d%%-*}" "SKIPPED: domain status $st (still deploying, retry later)"; continue; }
    ip=$(real_ip "$h")   # skip gateway-intercepted answers; SNI/Host stay the custom domain
    intercepted "${ip:-$h}" "$d" && { printf '%-18s %s\n' "api:${d%%-*}" "$MSG_INTERCEPTED"; continue; }
    check "api:${d%%-*}" "https://$d/" --connect-to "$d:443:${ip:-$h}:443"   # no DNS for the demo names
  done < <(rows apigw)
}
main | tee "results-$LABEL.txt"
