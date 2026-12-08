#!/usr/bin/env bash
# 1) Config compliance as reported by the scanner  2) live TLS probe showing real client impact.
source "$(dirname "$0")/lib.sh"
[[ -e $STATE ]] || die "no $STATE; run ./setup.sh first"
WAIT="${WAIT:-90}"   # seconds to let re-evaluation finish

echo "### 1. AWS Config compliance (scanner rules)"
RULES=$(aws configservice describe-config-rules --query "ConfigRules[?starts_with(ConfigRuleName,'pqc-')].ConfigRuleName" --output text)
[[ -n $RULES ]] || die "no 'pqc-*' Config rules in $AWS_DEFAULT_REGION - deploy the scanner first"
aws configservice start-config-rules-evaluation --config-rule-names $RULES >/dev/null 2>&1 \
  || echo "(evaluation trigger throttled/in progress - showing latest results)"
echo "waiting ${WAIT}s for evaluation..."; sleep "$WAIT"
for r in $RULES; do
  echo; echo "== $r"
  aws configservice get-compliance-details-by-config-rule --config-rule-name "$r" \
    --query 'EvaluationResults[].[EvaluationResultIdentifier.EvaluationResultQualifier.ResourceId,ComplianceType,Annotation]' --output text \
    | grep "$P" | sed -E 's#arn:aws:elasticloadbalancing:[^/]*:loadbalancer/(app|net)/##' | column -t -s$'\t' || echo "(no demo resources evaluated yet - Config may still be recording)"
done

echo; echo "### 2. Live TLS probe (what a real client experiences)"
OSSL="${OPENSSL:-$(command -v /opt/homebrew/opt/openssl@3/bin/openssl || command -v openssl)}"
"$OSSL" version | grep -q '^OpenSSL' || die "need OpenSSL (macOS ships LibreSSL): brew install openssl@3, then OPENSSL=/opt/homebrew/opt/openssl@3/bin/openssl"
PQ=1; "$OSSL" version | grep -Eq '^OpenSSL (3\.[5-9]|[4-9])' || { PQ=0; echo "WARN: OpenSSL < 3.5 has no ML-KEM; PQ column will be n/a"; }
T=$(command -v timeout || command -v gtimeout || true)

probe() { # host sni openssl-args... -> group name | ok | FAIL
  local o; o=$(${T:+"$T" 10} "$OSSL" s_client -connect "$1:443" -servername "$2" -brief "${@:3}" </dev/null 2>&1 || true)
  if grep -q 'Protocol version: TLSv' <<<"$o"; then grep -o 'group: .*' <<<"$o" | sed 's/group: //' | head -1 | grep . || echo ok; else echo FAIL; fi
}
fmt='%-18s %-44s %-8s %-8s %-10s %-16s\n'
printf "$fmt" RESOURCE POLICY TLS1.1 TLS1.2 "TLS1.3" "TLS1.3+PQ"
row() { # name policy host sni
  local pq=n/a
  [[ $PQ == 1 ]] && pq=$(probe "$3" "$4" -tls1_3 -groups X25519MLKEM768)
  printf "$fmt" "$1" "$2" \
    "$(probe "$3" "$4" -tls1_1 -cipher DEFAULT@SECLEVEL=0)" "$(probe "$3" "$4" -tls1_2)" \
    "$(probe "$3" "$4" -tls1_3 -groups X25519)" "$pq"
}
while IFS=$'\t' read -r _ name arn _; do
  pol=$(aws elbv2 describe-listeners --listener-arns "$arn" --query 'Listeners[0].[SslPolicy,LoadBalancerArn]' --output text)
  dns=$(aws elbv2 describe-load-balancers --load-balancer-arns "${pol##*$'\t'}" --query 'LoadBalancers[0].DNSName' --output text)
  row "${name#$P-}" "${pol%%$'\t'*}" "$dns" "$dns"
done < <(rows listener)
while IFS=$'\t' read -r _ d _ _; do
  info=$(aws apigateway get-domain-name --domain-name "$d" --query '[securityPolicy,regionalDomainName]' --output text)
  h=${info##*$'\t'}; ip=$(real_ip "$h")
  if intercepted "${ip:-$h}" "$d"; then printf '%-18s %s\n' "api:${d%%-*}" "$MSG_INTERCEPTED"; continue; fi
  row "api:${d%%-*}" "${info%%$'\t'*}" "${ip:-$h}" "$d"
done < <(rows apigw)
