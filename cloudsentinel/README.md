# CloudSentinel: attack lab and detection pipeline on AWS

A deliberately vulnerable EC2 victim, a five-stage attack chain run from Kali, and a
Sigma-style detection engine mapped to MITRE ATT&CK. It catches everything from a port scan
to stolen instance-role credentials being used from outside AWS.

> 📓 Progress and evidence: [docs/attack-log.md](docs/attack-log.md)
>
> Phase 1 (this folder): the lab, log collection, and local detections.
> Phase 2: the same engine in Lambda, triggered by S3, writing alerts to DynamoDB and SNS.
> Phase 3: dashboard and automated response.

## What gets logged

| Source | How it reaches S3 | Used by |
|---|---|---|
| VPC Flow Logs | native delivery → `vpcflow/` | NET-001 |
| `/var/log/auth.log` | Fluent Bit → `host/auth/` | SSH-001, SSH-002, HOST-002 |
| nginx access log (in front of DVWA) | Fluent Bit → `host/nginx/` | WEB-001 |
| auditd (execve + persistence watches) | Fluent Bit → `host/audit/` | HOST-001, HOST-003 |
| CloudTrail management events | native delivery → `cloudtrail/` | CLOUD-001, CLOUD-002 |

## Detections

| ID | Detection | ATT&CK | Severity |
|---|---|---|---|
| NET-001 | Port scan (≥15 distinct ports in 2 min) | T1046 | low |
| SSH-001 | SSH brute force (≥8 failures in 5 min) | T1110.001 | medium |
| SSH-002 | Successful login from the brute-forcing IP | T1110.001, T1078 | high |
| WEB-001 | SQL injection patterns in URL | T1190 | medium |
| HOST-001 | Web server user (www-data) ran an unexpected binary | T1059.004, T1505.003 | high |
| HOST-002 | New local account created | T1136.001 | medium |
| HOST-003 | Crontab modified by a logged-in user | T1053.003 | medium |
| CLOUD-001 | Instance-role credentials used from outside the instance | T1552.005, T1078.004 | critical |
| CLOUD-002 | Burst of AccessDenied errors (cloud discovery) | T1580, T1526 | medium |

Rules live in `detections/rules/*.yml`. Copy one to write a new one.

## Run it

Prerequisites: Terraform ≥ 1.6, AWS CLI v2 (with credentials for your lab account), Python 3.10+,
the Session Manager plugin, and Kali (a VM is fine).

```bash
cd infra
cp terraform.tfvars.example terraform.tfvars     # set your IP /32 and email
terraform init && terraform apply
```
Then follow [`attack/playbook.md`](attack/playbook.md).

Test the detections without AWS:
```bash
cd detections
pip install -r requirements.txt
python -m unittest discover -s tests -v
```

`run_local.py` exits with code 2 if any critical alert fires, so CI can gate on it.

## Cost and safety notes
- Everything is designed around the Free plan: no NAT gateway, no OpenSearch, a short 30-day log lifecycle, and a USD 5 budget alert.
- **Stop the instance between sessions and `terraform destroy` when you're done.** EC2 hours come out of your credits.
- If you already have a CloudTrail trail, set `create_trail = false`. Only the first copy of management events is free.
- The victim's security group allows only your /32. Never open it to `0.0.0.0/0`.
- The decoy bucket contains only fake data.
- IMDSv2 (the hardened run) stops SSRF and container-based credential theft. It does **not** stop an attacker who already has a shell on the host. The real fixes are least-privilege roles plus detection (CLOUD-001).
- Don't commit `terraform.tfvars`, `*.tfstate` or `infra/logs/` (see `.gitignore`).
