# PQC readiness demo (AWS Config scanner)

Scanner repo: https://github.com/aws-samples/sample-PQC-Readiness-using-AWS-Config
Blog: https://aws.amazon.com/blogs/security/automating-post-quantum-cryptography-readiness-using-aws-config/
Scanner rules (conformance pack, names start with `pqc-`): `elb-pqc-compliance`, `elb-legacy-tls`,
`apigateway-pqc-compliance`, `apigateway-legacy-tls`.

> Status: run end to end in us-east-1 (setup, baseline, `fix.sh tier2`; connectivity and TLS probes confirmed before and after).
> API Gateway checks need a network that does not intercept TLS (see CloudShell section). The final post-fix Config re-check is the "After" column below (expected, re-run `verify.sh` to confirm).

## Prerequisites
- AWS CLI v2, recent enough for `SecurityPolicy_*_PQ_*` API Gateway values and `put-integration --integration-target`.
- `openssl`, `zip`, and a curl that supports `--tlsv1.3` (macOS system curl does not: `brew install curl`; the script prefers `/opt/homebrew/opt/curl/bin/curl`, or set `CURL=`); a **default VPC** in the region.
- **OpenSSL 3.5+** for the PQ probe: `brew install openssl@3`, then
  `export OPENSSL=/opt/homebrew/opt/openssl@3/bin/openssl` (macOS LibreSSL won't work).
- AWS Config recording ELBv2 load balancers and API Gateway domain names.
- One region everywhere: `export AWS_REGION=us-east-1`.
- IAM permissions for EC2, ELBv2, ACM, API Gateway (v1 + v2), Lambda, IAM role create/delete, Config read.

## 0. Deploy the scanner (blog "Deploy to single account")
```bash
git clone https://github.com/aws-samples/sample-PQC-Readiness-using-AWS-Config.git
cd sample-PQC-Readiness-using-AWS-Config    # repo README says PQC-validation-using-config; use whichever dir exists
sam build
cd installation && chmod +x deploy-per-regions.sh && ./deploy-per-regions.sh $AWS_REGION
```

## Everything `setup.sh` creates (all tagged `Project=pqc-demo`, tracked in `.pqc-demo.state`)

**Shared plumbing**
| Resource | Name | Purpose |
|---|---|---|
| ACM certificate | imported, self-signed RSA 2048, 30 days, SAN `pqc-demo.example.com` + wildcard | Used by all TLS listeners and API domains. Not trusted, so tests use `curl -k`. |
| Security group | `pqc-demo-public-lb` | 443 from your public IP only; on the 4 public ALBs + 2 NLBs |
| Security group | `pqc-demo-ec2` | 80 from `public-lb` and `int-alb` SGs only |
| Security group | `pqc-demo-int-alb` | 80 from the VPC-link SG only |
| Security group | `pqc-demo-vpclink` | attached to the VPC link |
| EC2 instance | `pqc-demo-httpd` (t3.micro, AL2023, IMDSv2) | httpd serving `ok`; target for every ALB/NLB |
| Lambda + IAM role | `pqc-demo-fn`, `pqc-demo-lambda` | returns 200 `ok`; backend for `api:tls12` (no log permissions on purpose) |
| VPC link V2 | `pqc-demo` | API Gateway -> internal ALB |
| Target groups | one per load balancer (`pqc-demo-<lb>`) | HTTP:80 (ALBs) / TCP:80 (NLBs, client-IP preservation off) |

**Endpoints under test**: scanner result before the fix, and the policy / result after `./fix.sh tier2` (Tier 1 and the Tier 2 rows are already PQ, so `tier2` leaves them alone)
| Endpoint | Policy (before) | Tier | pqc rule | legacy-tls rule | Policy after `fix.sh tier2` | After (both rules) | Backend |
|---|---|---|---|---|---|---|---|
| ALB `alb-legacy` | ELBSecurityPolicy-2016-08 | 3 (worst) | NON_COMPLIANT | NON_COMPLIANT | ...TLS13-1-2-Res-PQ-2025-09 | COMPLIANT | httpd |
| ALB `alb-tls13-nopq` | ELBSecurityPolicy-TLS13-1-2-2021-06 | 3 | NON_COMPLIANT | COMPLIANT | ...TLS13-1-2-Res-PQ-2025-09 | COMPLIANT | httpd |
| ALB `alb-tier2` | ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09 | 2 | COMPLIANT | COMPLIANT | unchanged | COMPLIANT | httpd |
| ALB `alb-tier1` | ELBSecurityPolicy-TLS13-1-3-PQ-2025-09 | 1 | COMPLIANT | COMPLIANT | unchanged | COMPLIANT | httpd |
| NLB `nlb-nopq` | ELBSecurityPolicy-TLS13-1-2-2021-06 | 3 | NON_COMPLIANT | COMPLIANT | ...TLS13-1-2-Res-PQ-2025-09 | COMPLIANT | httpd |
| NLB `nlb-tier2` | ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09 | 2 | COMPLIANT | COMPLIANT | unchanged | COMPLIANT | httpd |
| API domain `legacy-<acct>.pqc-demo.example.com` | TLS_1_0 | 3 | NON_COMPLIANT | NON_COMPLIANT | SecurityPolicy_TLS13_1_2_PQ_2025_09 | COMPLIANT | internal ALB (VPC link) |
| API domain `tls12-<acct>...` | TLS_1_2 | 3 | NON_COMPLIANT | **NON_COMPLIANT** (see note) | SecurityPolicy_TLS13_1_2_PQ_2025_09 | COMPLIANT | Lambda |
| API domain `tier2-<acct>...` | SecurityPolicy_TLS13_1_2_PQ_2025_09 | 2 | COMPLIANT | COMPLIANT | unchanged | COMPLIANT | internal ALB (VPC link) |

Note on `tls12` legacy-tls: the domain is `TLS_1_2`, but the scanner evaluates the REST API and first reads the API's own default-endpoint
policy (`TLS_1_0` when unset); two Tier 3 policies tie, so it reports `TLS_1_0`. See "How the scanner evaluates API Gateway" below.

Each API domain has its own regional REST API (`pqc-demo-<label>`, `GET /`, stage `v1`, base path mapping on the domain).
Also created: **internal ALB** `pqc-demo-int-alb` (HTTP:80, no TLS policy) as the private backend for API Gateway.
**Unknown:** how the scanner rates this HTTP-only internal ALB (N/A, compliant or non-compliant). Check after the first
`verify.sh`; it will appear in the Config output. If it is noisy, give it an HTTPS listener with a PQ policy.

The pqc rule marks Tier 1 and Tier 2 both COMPLIANT, but the annotation names the tier ("Listener is Tier 1 (PQ-ready, TLS 1.3 only)" vs
"Tier 2 (PQ-ready, backward compatible)"). The live probe (TLS 1.2 column) shows the same difference on the wire.

**How the scanner evaluates API Gateway (verified against its source, `api-gateway-pqc.py`):** it evaluates REST *APIs*
(Config resource ids look like `restapis/<id>`), not domains. It reads the API's own `securityPolicy` (the default
`execute-api` endpoint, `TLS_1_0` if unset); if that is worse than Tier 2 it also checks mapped custom domains and keeps the best.
So `pqc-demo-tls12` is reported as `TLS_1_0` at first (API default and `TLS_1_2` are both Tier 3, the API default wins the tie), and
`fix.sh tier2` flips it once its domain is a PQ policy. The API's default endpoint still allows old TLS afterwards; in production set the
API-level policy or disable the default endpoint.

Cost while running: 7 load balancers (~$0.16/h) + t3.micro (~$0.01/h) + VPC link (check current pricing). Run `./cleanup.sh`.

## Scripts
| Script | What it does |
|---|---|
| `setup.sh` | Creates everything above (idempotent, resumable), waits for LBs and healthy targets (~5-10 min incl. VPC link). |
| `connectivity.sh [label]` | HTTPS GET to each public endpoint with 3 client profiles (default, TLS1.2-only, TLS1.3-only); writes `results-<label>.txt`. |
| `verify.sh` | Re-evaluates the `pqc-*` Config rules and prints compliance per resource, then a raw TLS probe (TLS1.1/1.2/1.3/PQ hybrid). |
| `fix.sh tier2\|tier1\|rollback` | Changes listener / API domain security policies. |
| `cleanup.sh` | Deletes everything via the state file; safe to re-run (takes several minutes: VPC link / ELB ENIs release slowly, API Gateway throttles `delete-rest-api`). |

## Demo flow
```bash
./setup.sh
./connectivity.sh before        # baseline: everything should be 200 for the default profile
./verify.sh                     # wait 10-15 min after setup first; baseline compliance + TLS matrix
```
Expected baseline TLS probe (names/columns vary with your OpenSSL build):
```
RESOURCE   POLICY                      TLS1.1 TLS1.2 TLS1.3 TLS1.3+PQ
alb-legacy ELBSecurityPolicy-2016-08   ok     ok     X25519 X25519      <- legacy allowed, no PQ negotiated
alb-tier2  ...Res-PQ-2025-09           FAIL   ok     X25519 X25519MLKEM768
alb-tier1  ...1-3-PQ-2025-09           FAIL   FAIL   X25519 X25519MLKEM768
```

### Before fixing: audit real clients (do not skip in production)
PQ policies need TLS 1.3 clients (Tier 2 keeps a 1.2 fallback, Tier 1 is 1.3-only). Enable ALB connection logs and
look at `tls_protocol`, `tls_cipher`, `client_ip`:
```bash
aws elbv2 modify-load-balancer-attributes --load-balancer-arn <alb-arn> --attributes \
  Key=connection_logs.s3.enabled,Value=true Key=connection_logs.s3.bucket,Value=<bucket> Key=connection_logs.s3.prefix,Value=pqc
```
(Bucket needs the ELB log-delivery policy, see the ALB connection-logs docs.) Clients logging TLSv1, TLSv1.1 or TLSv1.2
are your migration worklist. Not scripted here.

### Fix and measure impact
```bash
./fix.sh tier2                  # every non-PQ endpoint -> Tier 2 (TLS1.2+1.3 with PQ)
./connectivity.sh after
diff results-before.txt results-after.txt    # expect no diff: TLS1.2 and TLS1.3 clients still get 200
./verify.sh                     # after ~5 min: all pqc rules COMPLIANT; alb-legacy TLS1.1 -> FAIL, PQ -> X25519MLKEM768
```
Impact to report: TLS 1.0/1.1-only clients of `alb-legacy` and `api:legacy` now fail; TLS 1.2 and 1.3 clients keep working.

Optional, once the audit shows no TLS 1.2 clients:
```bash
./fix.sh tier1                  # ELB listeners -> TLS1.3-only PQ (asks for confirmation); API Gateway has no 1.3-only PQ policy
./connectivity.sh tier1
diff results-after.txt results-tier1.txt     # the tls1.2-only column flips to FAIL on ELBs = the migration risk, demonstrated
```
Rollback any step: `./fix.sh rollback` (restores the policies `setup.sh` created).

## Tear down
`./cleanup.sh`, then also remove the scanner stack/conformance pack if you no longer need it.
Local files left behind: `.pqc-demo.state` (deleted on success) and `results-*.txt`.

## Running the API checks from CloudShell (if your network intercepts TLS)
```bash
# on your laptop
cd .. && zip -r pqc-demo.zip pqc-demo -x 'pqc-demo/results-*'      # includes the hidden .pqc-demo.state
# CloudShell (us-east-1) -> Actions -> Upload file -> pqc-demo.zip, then:
unzip pqc-demo.zip && cd pqc-demo && chmod +x *.sh
AWS_REGION=us-east-1 ./connectivity.sh before-api api               # api rows only
```
Public LB rows must be run from your laptop (their security group admits only your IP). Run `./connectivity.sh before lb` there.

## Known limits
- If your network does TLS inspection, API Gateway probes are reported as `SKIPPED ... intercepted` (the gateway serves its own cert for the demo domains). Run `connectivity.sh` / `verify.sh` for the API rows from AWS CloudShell in the same region. Config results are unaffected.
- Self-signed cert and non-resolving `example.com` names: only suitable for a demo; probes use `-k` / `--connect-to`.
- `setup.sh` is resumable: re-run it after any failure. It skips anything already in `.pqc-demo.state` and never modifies existing resources.
  Small gap: if it dies between creating a resource and recording it, that one resource is orphaned (find it by the `Project=pqc-demo` tag).
- `fix.sh` API Gateway updates retry with/without `endpointAccessMode` (guessed from docs, untested).
- Connection-log audit is manual. CloudFront is not covered by this scanner.
