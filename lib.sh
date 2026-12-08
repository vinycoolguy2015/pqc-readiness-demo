# Shared helpers. Sourced by the other scripts.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
export AWS_PAGER="" AWS_RETRY_MODE=adaptive AWS_MAX_ATTEMPTS=10   # API Gateway throttles hard
export AWS_DEFAULT_REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-us-east-1}}"   # must match the region the scanner is deployed to
STATE=.pqc-demo.state      # TSV: kind <tab> name <tab> id <tab> initial policy
P=pqc-demo
TIER2_ELB=ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09   # TLS1.2+1.3, PQ hybrid
TIER1_ELB=ELBSecurityPolicy-TLS13-1-3-PQ-2025-09       # TLS1.3 only, PQ hybrid
TIER2_API=SecurityPolicy_TLS13_1_2_PQ_2025_09
die()   { echo "ERROR: $*" >&2; exit 1; }
rec()   { printf '%s\t%s\t%s\t%s\n' "$1" "$2" "${3:--}" "${4:--}" >> "$STATE"; }
rows()  { awk -F'\t' -v k="$1" '$1==k' "$STATE"; }
is_pq() { [[ "$1" == *PQ* ]]; }   # every PQ-ready ELB/API policy name contains "PQ"

# API Gateway "SecurityPolicy_*" policies may require endpoint-access-mode; try plain, then STRICT, then BASIC.
# shortcut: guessed from docs, not tested against every CLI version; upgrade by pinning the exact flag once confirmed.
apigw_set() { # domain policy
  local m err=""
  for m in "" STRICT BASIC; do   # endpoint-access-mode only applies to SecurityPolicy_* values; try plain first
    err=$(aws apigateway update-domain-name --domain-name "$1" \
      --patch-operations "op=replace,path=/securityPolicy,value=$2" ${m:+"op=replace,path=/endpointAccessMode,value=$m"} 2>&1) && return 0
  done
  echo "failed to update API Gateway domain $1 to $2: $err" >&2; return 1
}

listener_host() { # listener-arn -> DNS name of its load balancer
  local lb; lb=$(aws elbv2 describe-listeners --listener-arns "$1" --query 'Listeners[0].LoadBalancerArn' --output text)
  aws elbv2 describe-load-balancers --load-balancer-arns "$lb" --query 'LoadBalancers[0].DNSName' --output text
}

# got <kind> <name> -> prints the recorded id and succeeds if setup already created it (idempotency)
got() { awk -F'\t' -v k="$1" -v n="$2" '$1==k && $2==n {print $3; f=1; exit} END{exit !f}' "$STATE"; }
# tol <cmd...>: run, but treat "already exists" style errors as success
tol() { local o; o=$("$@" 2>&1) && return 0
  grep -qiE 'conflict|already ?exist|duplicate' <<<"$o" && return 0; echo "$o" >&2; return 1; }

# real_ip <host>: first A record outside 100.64.0.0/10 (some networks answer with a TLS-inspecting gateway in that range). Empty if none.
real_ip() { dig +short A "$1" 2>/dev/null | grep -E '^[0-9]+(\.[0-9]+){3}$' | grep -Ev '^100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.' | head -1 || true; }

# intercepted <connect-host> <sni>: true if the server presents a cert other than our demo cert (CN=pqc-demo.example.com),
# e.g. a TLS-inspecting gateway on the network path.
intercepted() {
  local o="${OPENSSL:-$(command -v /opt/homebrew/opt/openssl@3/bin/openssl || command -v openssl)}" s
  s=$(echo | "$o" s_client -connect "$1:443" -servername "$2" 2>/dev/null | "$o" x509 -noout -subject 2>/dev/null || true)
  ! grep -Eq 'CN ?= ?pqc-demo\.example\.com' <<<"$s"
}
MSG_INTERCEPTED="SKIPPED: a network device is intercepting TLS to this API (cert is not ours). Run this from AWS CloudShell in the same region."
