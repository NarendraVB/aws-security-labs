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
ports. Only 22 and 80 were `ACCEPT`; the security group dropped the other 198, and each drop was
logged as `REJECT`.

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

## Stage 2: SSH brute force, T1110.001
*(pending)*
