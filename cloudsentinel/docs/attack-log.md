# CloudSentinel: attack and detection log

A running record of each attack stage: what was done, what each log source recorded,
and what fired. This file is the raw material for the final incident report.

**Lab facts**

| Item | Value |
|---|---|
| Region | ap-southeast-2 (Sydney) |
| Victim | `i-00f39988914ecee40`, Ubuntu 24.04, t3.micro |
| Victim IPs | public `13.211.62.217` (changes on stop/start), private `10.20.1.112` |
| Attacker | Kali VM (VirtualBox, NAT) on the home network. Shown as `ATTACKER_IP` below. |
| Lab built | 2026-12-27 ~18:15 UTC (`terraform apply`, 22 resources) |

Pipeline check after the build: all five log sources arrived in S3 within about 10 minutes
(`cloudtrail/`, `vpcflow/`, `host/auth/`, `host/audit/`, `host/nginx/`).

---

## Stage 1: Reconnaissance (port scan), T1046

**Attack window:** 2026-12-27 18:25:53 → 18:27:04 UTC

**Commands (attacker)**
```bash
sudo nmap -sS -T3 --top-ports 200 13.211.62.217
nmap -sV -p 22,80 13.211.62.217
```

**Attacker's view**
- SYN scan of 200 ports took 3.54 s. Result: `22/tcp open ssh`, `80/tcp open http`; 198 filtered (no response)
- Version scan: `OpenSSH 9.6p1 Ubuntu 3ubuntu13.20` and `nginx 1.24.0 (Ubuntu)`, OS Linux

**What the logs recorded (VPC Flow Logs)**
```
2 696718015070 eni-0aa53c0ade3d23395 ATTACKER_IP 10.20.1.112 55436 80 6 6 1100 1798395587 1798395615 ACCEPT OK
2 696718015070 eni-0aa53c0ade3d23395 10.20.1.112 ATTACKER_IP 80 55436 6 8 7304 1798395587 1798395615 ACCEPT OK
```
Fields: version, account, ENI, **src**, **dst**, srcport, **dstport**, protocol (6 = TCP), packets,
bytes, start, end, **action**, status. The scan shows up as one source hitting many destination
ports. Only 22 and 80 were `ACCEPT`; the security group dropped the rest, and each drop was
logged as `REJECT`.

Counting distinct rejected destination ports from the attacker:
```bash
zcat $(find logs/vpcflow -name '*.gz') | grep ATTACKER_IP | grep REJECT | awk '{print $7}' | sort -un | wc -l
197
```
197 rejected ports + 2 open = 199. nmap reported 198 filtered; the difference of one is normal
for flow logs, which sample connections in 60-second aggregation windows.

**Detection**
```
Parsed 950 events: audit=1, auth=8, cloudtrail=62, nginx=20, vpcflow=859
Loaded 9 rules, 1 alerts

2026-12-27 18:25:46Z  LOW  NET-001  Port scan against lab VPC  srcaddr=ATTACKER_IP  [T1046]
```
- ✅ NET-001 fired: ≥15 distinct destination ports from one source within 120 s
- ✅ No false positives: the other 949 events (setup activity, SSM agent, CloudTrail
  management events, the analyst loading DVWA) raised nothing
- The alert time (18:25:46) is a few seconds before the nmap start time. Flow logs group
  packets into 60-second windows and report the window's start time, not each packet's.

**Analyst notes**
- A scan alone is low severity. It matters when the same IP shows up in later alerts
  (SSH, web). Watch for this source in Stage 2.
- Defense: only two ports are reachable. Restricting the security group to one /32 shrinks the
  attack surface to two services.

---

## Stage 2: SSH brute force and initial access, T1110.001 / T1078

**Attack window:** 2026-12-27 18:36:35 → 18:39:48 UTC

**Commands (attacker)**
```bash
hydra -l devops -P attack/wordlist.txt -t 4 -W 1 ssh://13.211.62.217
ssh devops@13.211.62.217
whoami; id; hostname
```

**Attacker's view**
- Hydra ran 18:36:48 → 18:38:01 UTC: 51 candidate passwords, 4 parallel tasks, about 44 tries/min
- Result: `[22][ssh] host: 13.211.62.217  login: devops  password: sunshine1`
- Interactive login succeeded at 18:39:19 (three mistyped password attempts just before it)
- On the box: user `devops`, host `ip-10-20-1-112`, Ubuntu 24.04.5 LTS, kernel 7.0.0-1021-aws.
  The login banner showed **13 pending updates, 12 of them security updates**, so the host is unpatched.

**What the logs recorded (`/var/log/auth.log`)**
```
2026-12-27T18:37:57.579361+00:00 ip-10-20-1-112 sshd[3618]: Failed password for devops from ATTACKER_IP port 63721 ssh2
2026-12-27T18:37:58.964413+00:00 ip-10-20-1-112 sshd[3614]: Accepted password for devops from ATTACKER_IP port 63719 ssh2
2026-12-27T18:38:01.057651+00:00 ip-10-20-1-112 sshd[3616]: Failed password for devops from ATTACKER_IP port 63720 ssh2
2026-12-27T18:38:28.311735+00:00 ip-10-20-1-112 sshd[3770]: Failed password for devops from ATTACKER_IP port 63723 ssh2
2026-12-27T18:38:51.623852+00:00 ip-10-20-1-112 sshd[3770]: message repeated 2 times: [ Failed password for devops from ATTACKER_IP port 63723 ssh2]
2026-12-27T18:39:19.685324+00:00 ip-10-20-1-112 sshd[3805]: Accepted password for devops from ATTACKER_IP port 49574 ssh2
```
How to read it:
- Bursts of `Failed password` lines with **different source ports** and **different sshd PIDs**
  within the same second show several parallel connections, the signature of a tool like Hydra rather than a person.
- `Accepted password` at 18:37:58 is **Hydra's own successful guess**. The other Hydra tasks
  kept failing for a few seconds afterwards before Hydra stopped.
- `Accepted password` at 18:39:19 is the **interactive login**: a new source port and a new PID,
  about 80 seconds later.

**Detection**
```
Parsed 2286 events: audit=213, auth=121, cloudtrail=117, nginx=20, vpcflow=1815
Loaded 9 rules, 4 alerts

2026-12-27 18:25:46Z  LOW     NET-001  Port scan against lab VPC               srcaddr=ATTACKER_IP  [T1046]
2026-12-27 18:36:58Z  MEDIUM  SSH-001  SSH password brute force                src_ip=ATTACKER_IP   [T1110.001]
2026-12-27 18:37:58Z  HIGH    SSH-002  Successful SSH login after brute force  src_ip=ATTACKER_IP   [T1110.001, T1078]
2026-12-27 18:39:19Z  HIGH    SSH-002  Successful SSH login after brute force  src_ip=ATTACKER_IP   [T1110.001, T1078]
```
- ✅ SSH-001 fired about 10 seconds into the attack (8 failures in under 5 minutes)
- ✅ SSH-002 fired for **both** successful logins: Hydra's guess and the interactive session
- ✅ Still no false positives (2286 events)
- **Correlation:** the same source IP appears in NET-001 (Stage 1) → SSH-001 → SSH-002.
  That's a single attacker progressing through the kill chain: recon → credential access → initial access.

**Analyst notes and findings**
- **Severity: HIGH, account `devops` compromised.** A real response would be to lock the account,
  kill its sessions (`pkill -u devops`), rotate the password, review its commands (auditd `user_exec`),
  and block the source IP.
- **Root causes:** password authentication enabled on an internet-facing SSH service, a weak
  password found in a common wordlist, and no rate limiting (fail2ban) or MFA.
- **Detection gap found:** rsyslog collapses identical lines into `message repeated N times: [...]`.
  The parser counted that line as one failure, so a slow brute force could be undercounted.
  **Fixed:** `parse_auth()` now expands the repeat count into N events, with a regression test
  (`test_rsyslog_repeated_lines_are_counted`).
- **Tuning idea:** SSH-002 fired twice for one incident. Grouping follow-up alerts with the same
  source IP into one case is a job for the case-management phase.

---

## Stage 3: Web exploitation, T1190 / T1059.004
*(pending)*
