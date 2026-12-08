#!/usr/bin/env bash
# fix.sh tier2    : move every non-PQ resource to a Tier 2 (TLS1.2+1.3, PQ) policy   <- safe first step
# fix.sh tier1    : move Tier 2 ELB listeners to TLS1.3-only PQ policy              <- only after client audit
# fix.sh rollback : restore the policies setup.sh created
source "$(dirname "$0")/lib.sh"
MODE="${1:-tier2}"
[[ -e $STATE ]] || die "no $STATE; run ./setup.sh first"
case $MODE in tier2|tier1|rollback) ;; *) die "usage: fix.sh tier2|tier1|rollback" ;; esac
if [[ $MODE == tier1 ]]; then
  read -r -p "TLS 1.2-only clients WILL fail. Have you audited client TLS versions? [y/N] " a; [[ $a == y ]] || exit 1
fi

target() { # kind current initial -> new policy, or nothing
  case $MODE in
    tier2)    is_pq "$2" || { [[ $1 == apigw ]] && echo "$TIER2_API" || echo "$TIER2_ELB"; } ;;
    tier1)    [[ $1 == listener && $2 == "$TIER2_ELB" ]] && echo "$TIER1_ELB" || true ;;   # API GW has no TLS1.3-only PQ policy
    rollback) [[ $2 != "$3" ]] && echo "$3" || true ;;
  esac
}
while IFS=$'\t' read -r kind name id init; do
  case $kind in
    listener) cur=$(aws elbv2 describe-listeners --listener-arns "$id" --query 'Listeners[0].SslPolicy' --output text) ;;
    apigw)    cur=$(aws apigateway get-domain-name --domain-name "$name" --query securityPolicy --output text) ;;
    *) continue ;;
  esac
  new=$(target "$kind" "$cur" "$init")
  if [[ -z $new ]]; then echo "skip   $name ($cur)"; continue; fi
  echo "update $name: $cur -> $new"
  if [[ $kind == listener ]]; then aws elbv2 modify-listener --listener-arn "$id" --ssl-policy "$new" >/dev/null
  else apigw_set "$name" "$new"; fi
done < "$STATE"
echo "Done. Config re-evaluates on the config change (a few minutes); then run ./verify.sh"
