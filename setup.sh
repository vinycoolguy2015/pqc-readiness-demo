#!/usr/bin/env bash
# Creates a mix of PQC-compliant / non-compliant ALB, NLB and API Gateway endpoints, all backed by a real httpd/Lambda.
# Idempotent: safe to re-run after a failure or interruption; it only creates what the state file doesn't already have.
# It never changes existing resources (e.g. policies changed by fix.sh stay as they are; use fix.sh rollback).
source "$(dirname "$0")/lib.sh"
touch "$STATE"
trap 'echo "FAILED - fix the cause and re-run ./setup.sh to resume (or ./cleanup.sh to remove everything)" >&2' ERR
D=$(mktemp -d); trap 'rm -rf "$D"' EXIT

ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
echo "Account $ACCOUNT, region $AWS_DEFAULT_REGION"

# Preflight: Config must be recording, and the scanner should be deployed.
aws configservice describe-configuration-recorders --query 'ConfigurationRecorders[0].name' --output text | grep -qv '^None$' \
  || die "AWS Config recorder not found in $AWS_DEFAULT_REGION"
[[ -n $(aws configservice describe-config-rules --query "ConfigRules[?starts_with(ConfigRuleName,'pqc-')].ConfigRuleName" --output text) ]] \
  || echo "WARN: no 'pqc-*' Config rules found - deploy the scanner (README step 0) before verifying"

VPC=$(aws ec2 describe-vpcs --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text)
[[ $VPC != None ]] || die "no default VPC in this region"
# Only AZs that offer the instance type (e.g. us-east-1e has no t3); the same subnets host the LBs, VPC link and instance.
AZS=$(aws ec2 describe-instance-type-offerings --location-type availability-zone --filters Name=instance-type,Values=t3.micro \
  --query 'InstanceTypeOfferings[].Location' --output text | tr -s '[:space:]' ',' | sed 's/,$//')
[[ -n $AZS ]] || die "t3.micro not offered in any AZ of $AWS_DEFAULT_REGION"
SUBNETS=$(aws ec2 describe-subnets --filters Name=vpc-id,Values="$VPC" Name=default-for-az,Values=true Name=availability-zone,Values="$AZS" \
  --query 'sort_by(Subnets,&AvailabilityZone)[:2].SubnetId' --output text)
[[ $SUBNETS == *[[:space:]]* ]] || die "need default subnets in 2 AZs that offer t3.micro (got: $SUBNETS)"
SUBNET1=${SUBNETS%%[[:space:]]*}
MYIP=$(curl -fsS https://checkip.amazonaws.com | tr -d '[:space:]')

# ---- Certificate (self-signed, imported to ACM; used by every ELB listener and API domain)
if ! CERT=$(got cert acm); then
  cat > "$D/c.cnf" <<CNF
[req]
distinguished_name=dn
x509_extensions=v3
prompt=no
[dn]
CN=pqc-demo.example.com
[v3]
subjectAltName=DNS:pqc-demo.example.com,DNS:*.pqc-demo.example.com
CNF
  openssl req -x509 -newkey rsa:2048 -nodes -days 30 -config "$D/c.cnf" -keyout "$D/k.pem" -out "$D/c.pem" 2>/dev/null
  CERT=$(aws acm import-certificate --certificate "fileb://$D/c.pem" --private-key "fileb://$D/k.pem" \
    --tags Key=Project,Value=$P --query CertificateArn --output text)
  rec cert acm "$CERT"
fi

# ---- Security groups (ec2 first and recorded first so cleanup deletes it before the groups it references)
sgmk() { local id
  id=$(got sg "$P-$1") && { echo "$id"; return; }
  id=$(aws ec2 create-security-group --group-name "$P-$1" --description "pqc demo $1" --vpc-id "$VPC" \
    --tag-specifications "ResourceType=security-group,Tags=[{Key=Project,Value=$P}]" --query GroupId --output text)
  rec sg "$P-$1" "$id"; echo "$id"; }
ing() { tol aws ec2 authorize-security-group-ingress --group-id "$1" --protocol tcp --port "$2" "${@:3}" >/dev/null; }
ESG=$(sgmk ec2); IASG=$(sgmk int-alb); VSG=$(sgmk vpclink); SG=$(sgmk public-lb)
ing "$SG"   443 --cidr "$MYIP/32"        # public ALBs/NLBs: 443 from this machine only (re-run adds your new IP if it changed)
ing "$ESG"  80  --source-group "$SG"     # instance: 80 from public LBs and internal ALB only
ing "$ESG"  80  --source-group "$IASG"
ing "$IASG" 80  --source-group "$VSG"    # internal ALB: 80 from the API Gateway VPC link only

# ---- Backend: one httpd instance shared by every load balancer
if ! INST=$(got ec2 $P-httpd); then
  cat > "$D/ud.sh" <<'UD'
#!/bin/bash
dnf install -y httpd
echo ok > /var/www/html/index.html
systemctl enable --now httpd
UD
  INST=$(aws ec2 run-instances --image-id resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64 \
    --instance-type t3.micro --subnet-id "$SUBNET1" --security-group-ids "$ESG" --user-data "file://$D/ud.sh" \
    --metadata-options HttpTokens=required \
    --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=$P-httpd},{Key=Project,Value=$P}]" \
    --query 'Instances[0].InstanceId' --output text)
  rec ec2 $P-httpd "$INST"
fi

mk_tg() { # name protocol -> arn (instance target on :80)
  local tg
  if ! tg=$(got tg "$P-$1"); then
    tg=$(aws elbv2 create-target-group --name "$P-$1" --protocol "$2" --port 80 --vpc-id "$VPC" \
      --query 'TargetGroups[0].TargetGroupArn' --output text)
    rec tg "$P-$1" "$tg"
  fi
  # NLB with a security group: targets must see the NLB, not the client, as source
  [[ $2 != TCP ]] || aws elbv2 modify-target-group-attributes --target-group-arn "$tg" \
    --attributes Key=preserve_client_ip.enabled,Value=false >/dev/null
  aws elbv2 register-targets --target-group-arn "$tg" --targets "Id=$INST" >/dev/null   # idempotent
  echo "$tg"; }

mk_lb() { # name type(application|network) protocol(HTTPS|TLS) tgproto policy
  local lb tg l
  if ! lb=$(got lb "$P-$1"); then
    lb=$(aws elbv2 create-load-balancer --name "$P-$1" --type "$2" --subnets $SUBNETS --security-groups "$SG" \
      --tags Key=Project,Value=$P --query 'LoadBalancers[0].LoadBalancerArn' --output text)
    rec lb "$P-$1" "$lb"
  fi
  tg=$(mk_tg "$1" "$4")
  got listener "$P-$1" >/dev/null && return
  l=$(aws elbv2 create-listener --load-balancer-arn "$lb" --protocol "$3" --port 443 --ssl-policy "$5" \
    --certificates "CertificateArn=$CERT" --default-actions "Type=forward,TargetGroupArn=$tg" \
    --query 'Listeners[0].ListenerArn' --output text)
  rec listener "$P-$1" "$l" "$5"
}
mk_alb() { mk_lb "$1" application HTTPS HTTP "$2"; }   # name policy
mk_nlb() { mk_lb "$1" network TLS TCP "$2"; }          # name policy

# ---- Internal ALB (HTTP :80, no TLS policy) = private backend for API Gateway
if ! ILB_ARN=$(got lb $P-int-alb); then
  ILB_ARN=$(aws elbv2 create-load-balancer --name $P-int-alb --type application --scheme internal --subnets $SUBNETS \
    --security-groups "$IASG" --tags Key=Project,Value=$P --query 'LoadBalancers[0].LoadBalancerArn' --output text)
  rec lb $P-int-alb "$ILB_ARN"
fi
ITG=$(mk_tg int-alb HTTP)
[[ $(aws elbv2 describe-listeners --load-balancer-arn "$ILB_ARN" --query 'length(Listeners)' --output text) -gt 0 ]] \
  || aws elbv2 create-listener --load-balancer-arn "$ILB_ARN" --protocol HTTP --port 80 \
       --default-actions "Type=forward,TargetGroupArn=$ITG" >/dev/null
ILB_DNS=$(aws elbv2 describe-load-balancers --load-balancer-arns "$ILB_ARN" --query 'LoadBalancers[0].DNSName' --output text)

# ---- Lambda backend (api:tls12). No logging policy attached on purpose: keeps cleanup small.
if ! FN=$(got lambda $P-fn); then
  if ! got iamrole $P-lambda >/dev/null; then
    aws iam create-role --role-name $P-lambda --tags Key=Project,Value=$P --output text --query Role.Arn \
      --assume-role-policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}' >/dev/null
    rec iamrole $P-lambda
  fi
  ROLE_ARN=$(aws iam get-role --role-name $P-lambda --query Role.Arn --output text)
  cat > "$D/index.py" <<'PY'
def handler(event, context):
    return {"statusCode": 200, "body": "ok"}
PY
  (cd "$D" && zip -q fn.zip index.py)
  FN=""
  for _ in 1 2 3 4 5 6; do   # new IAM roles take a few seconds to become assumable
    FN=$(aws lambda create-function --function-name $P-fn --runtime python3.12 --handler index.handler --role "$ROLE_ARN" \
      --zip-file "fileb://$D/fn.zip" --tags Project=$P --query FunctionArn --output text 2>/dev/null) && break
    sleep 5
  done
  [[ -n $FN ]] || die "lambda creation failed"
  rec lambda $P-fn "$FN"
fi

# ---- VPC link V2 (API Gateway -> internal ALB)
if ! VL=$(got vpclink $P); then
  VL=$(aws apigatewayv2 create-vpc-link --name $P --subnet-ids $SUBNETS --security-group-ids "$VSG" \
    --tags Project=$P --query VpcLinkId --output text)
  rec vpclink $P "$VL"
fi
echo "Waiting for VPC link..."
for _ in $(seq 40); do
  [[ $(aws apigatewayv2 get-vpc-link --vpc-link-id "$VL" --query VpcLinkStatus --output text) == AVAILABLE ]] && break
  sleep 15
done

mk_api() { # label policy lambda|alb
  local d="$1-$ACCOUNT.pqc-demo.example.com" m api root
  if ! got apigw "$d" >/dev/null; then
    # endpoint-access-mode only applies to SecurityPolicy_* values (docs: STRICT or BASIC); legacy TLS_1_x take none
    local modes="" err="" made=0; [[ $2 == SecurityPolicy_* ]] && modes="STRICT BASIC"
    for m in ${modes:-NONE}; do
      for _ in 1 2 3 4 5 6 7 8; do   # create-domain-name is tightly rate-limited: back off on throttling
        err=$(aws apigateway create-domain-name --domain-name "$d" --regional-certificate-arn "$CERT" \
          --endpoint-configuration types=REGIONAL --security-policy "$2" $([[ $m == NONE ]] || echo --endpoint-access-mode "$m") 2>&1) \
          && { made=1; break 2; }
        [[ $err == *TooManyRequests* ]] || break
        echo "  throttled, retrying in 30s..." >&2; sleep 30
      done
      echo "  create-domain-name [$m] failed: $err" >&2
    done
    [[ $made == 1 ]] || { echo "failed to create API domain $d ($2)" >&2; return 1; }
    rec apigw "$d" - "$2"
  fi
  if ! api=$(got restapi "$P-$1"); then
    api=$(aws apigateway create-rest-api --name "$P-$1" --endpoint-configuration types=REGIONAL --tags Project=$P --query id --output text)
    rec restapi "$P-$1" "$api"
  fi
  root=$(aws apigateway get-resources --rest-api-id "$api" --query 'items[?path==`/`].id | [0]' --output text)
  tol aws apigateway put-method --rest-api-id "$api" --resource-id "$root" --http-method GET --authorization-type NONE >/dev/null
  if [[ $3 == lambda ]]; then
    aws apigateway put-integration --rest-api-id "$api" --resource-id "$root" --http-method GET --type AWS_PROXY \
      --integration-http-method POST --uri "arn:aws:apigateway:$AWS_DEFAULT_REGION:lambda:path/2015-03-31/functions/$FN/invocations" >/dev/null
    tol aws lambda add-permission --function-name $P-fn --statement-id "$api" --action lambda:InvokeFunction \
      --principal apigateway.amazonaws.com --source-arn "arn:aws:execute-api:$AWS_DEFAULT_REGION:$ACCOUNT:$api/*/GET/" >/dev/null
  else
    aws apigateway put-integration --rest-api-id "$api" --resource-id "$root" --http-method GET --type HTTP_PROXY \
      --integration-http-method GET --connection-type VPC_LINK --connection-id "$VL" \
      --integration-target "$ILB_ARN" --uri "http://$ILB_DNS/" >/dev/null
  fi
  aws apigateway create-deployment --rest-api-id "$api" --stage-name v1 >/dev/null
  tol aws apigateway create-base-path-mapping --domain-name "$d" --rest-api-id "$api" --stage v1 >/dev/null
}

#            name            policy                                    -> expected PQC state
mk_alb alb-legacy      ELBSecurityPolicy-2016-08                  # Tier 3, allows TLS 1.0/1.1
mk_alb alb-tls13-nopq  ELBSecurityPolicy-TLS13-1-2-2021-06        # Tier 3, modern TLS but no PQ
mk_alb alb-tier2       "$TIER2_ELB"                               # Tier 2
mk_alb alb-tier1       "$TIER1_ELB"                               # Tier 1
mk_nlb nlb-nopq        ELBSecurityPolicy-TLS13-1-2-2021-06        # Tier 3
mk_nlb nlb-tier2       "$TIER2_ELB"                               # Tier 2
mk_api legacy          TLS_1_0       alb                          # Tier 3, allows TLS 1.0/1.1 -> internal ALB
mk_api tls12           TLS_1_2       lambda                       # Tier 3, no PQ              -> Lambda
mk_api tier2           "$TIER2_API"  alb                          # Tier 2                     -> internal ALB

echo "Waiting for load balancers and httpd targets (a few minutes)..."
aws elbv2 wait load-balancer-available --load-balancer-arns $(rows lb | cut -f3)
for tg in $(rows tg | cut -f3); do aws elbv2 wait target-in-service --target-group-arn "$tg"; done
echo "Waiting for API Gateway domains to finish deploying (up to ~20 min)..."
for _ in $(seq 80); do
  st=$(for d in $(rows apigw | cut -f2); do aws apigateway get-domain-name --domain-name "$d" --query domainNameStatus --output text; done | sort -u | tr '\n' ' ')
  [[ $st == "AVAILABLE " ]] && break; echo "  domain status: $st"; sleep 15
done
echo "Done. Run ./connectivity.sh before; Config needs 10-15 min to record, then ./verify.sh"
