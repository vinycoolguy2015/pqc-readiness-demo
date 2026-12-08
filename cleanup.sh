#!/usr/bin/env bash
# Deletes everything setup.sh created (driven by the state file). Safe to re-run.
source "$(dirname "$0")/lib.sh"
[[ -e $STATE ]] || die "no $STATE; nothing to clean"
fail=0
retry() { local i o; for i in $(seq 20); do o=$("$@" 2>&1) && return 0
  grep -qiE 'not ?found|does not exist|NoSuchEntity' <<<"$o" && return 0   # already deleted (re-run)
  sleep 15; done; fail=1; echo "WARN: could not run: $*: $o" >&2; }
each() { local n id; while IFS=$'\t' read -r _ n id _; do eval "$2"; done < <(rows "$1"); }   # $2 may use $n (name) and $id

each apigw   'retry aws apigateway delete-domain-name --domain-name "$n"'
each restapi 'retry aws apigateway delete-rest-api --rest-api-id "$id"'      # API Gateway throttles this to ~1 per 30s
each vpclink 'retry aws apigatewayv2 delete-vpc-link --vpc-link-id "$id"'
each lambda  'retry aws lambda delete-function --function-name "$n"'
each iamrole 'retry aws iam delete-role --role-name "$n"'
LBS=$(rows lb | cut -f3)
for lb in $LBS; do aws elbv2 delete-load-balancer --load-balancer-arn "$lb" || true; done   # listeners go with the LB
[[ -z $LBS ]] || aws elbv2 wait load-balancers-deleted --load-balancer-arns $LBS || true
each tg      'retry aws elbv2 delete-target-group --target-group-arn "$id"'
each ec2     'aws ec2 terminate-instances --instance-ids "$id" >/dev/null; aws ec2 wait instance-terminated --instance-ids "$id" || true'
each sg      'retry aws ec2 delete-security-group --group-id "$id"'           # waits for ELB / VPC-link ENIs to release
each cert    'retry aws acm delete-certificate --certificate-arn "$id"'
[[ $fail == 0 ]] && { rm -f "$STATE"; echo "Cleaned up."; } || echo "Some deletions failed; state file kept, re-run ./cleanup.sh"
