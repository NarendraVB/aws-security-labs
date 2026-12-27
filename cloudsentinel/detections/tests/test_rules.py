"""Each rule must fire on its attack sample and stay quiet on normal activity.

    cd detections && python -m unittest discover -s tests -v
"""
import gzip
import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from engine import Engine, load_rules  # noqa: E402
from parsers import parse_bytes  # noqa: E402

ATTACKER = "203.0.113.50"
VICTIM_PUB = "13.200.10.20"
VICTIM_PRIV = "10.20.1.15"
ROLE_ARN = "arn:aws:sts::111122223333:assumed-role/cloudsentinel-victim-role/i-0abc123"
T0 = 1767000000  # base epoch


def iso(t):
    from datetime import datetime, timezone
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000000+00:00")


def ct_iso(t):
    from datetime import datetime, timezone
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def nginx_ts(t):
    from datetime import datetime, timezone
    return datetime.fromtimestamp(t, timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")


def attack_samples():
    s = {}
    # stage 1: port scan (flow logs)
    flow = ["version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status"]
    for i, port in enumerate([21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080, 8443]):
        act = "ACCEPT" if port in (22, 80) else "REJECT"
        flow.append(f"2 111122223333 eni-0abc {ATTACKER} {VICTIM_PRIV} 40000 {port} 6 1 44 {T0 + i} {T0 + i + 59} {act} OK")
    s["vpcflow/AWSLogs/111122223333/vpcflowlogs/ap-south-1/2026/12/27/flow.log.gz"] = "\n".join(flow)

    # stage 2: brute force then success, stage 4: sudo useradd
    auth = []
    for i in range(12):
        auth.append(f"{iso(T0 + 100 + i * 3)} ip-10-20-1-15 sshd[{2000 + i}]: Failed password for devops from {ATTACKER} port {50000 + i} ssh2")
    auth.append(f"{iso(T0 + 140)} ip-10-20-1-15 sshd[2100]: Accepted password for devops from {ATTACKER} port 50100 ssh2")
    auth.append(f"{iso(T0 + 400)} ip-10-20-1-15 sudo[2200]:   devops : TTY=pts/0 ; PWD=/home/devops ; USER=root ; COMMAND=/usr/sbin/useradd -m backdoor")
    auth.append(f"{iso(T0 + 400)} ip-10-20-1-15 useradd[2201]: new user: name=backdoor, UID=1002, GID=1002, home=/home/backdoor, shell=/bin/sh, from=/dev/pts/0")
    s["host/auth/2026/12/27/000000-a.gz"] = "\n".join(auth)

    # stage 3: SQLi in URL
    ng = [
        f'{ATTACKER} - - [{nginx_ts(T0 + 200)}] "GET /vulnerabilities/sqli/?id=1%27+UNION+SELECT+user%2Cpassword+FROM+users--+&Submit=Submit HTTP/1.1" 200 4512 "-" "Mozilla/5.0"',
    ]
    s["host/nginx/2026/12/27/000000-b.gz"] = "\n".join(ng)

    # stage 3: command injection -> www-data runs whoami ; stage 4: crontab write by devops (auid 1001)
    audit = [
        f'type=SYSCALL msg=audit({T0 + 250}.100:900): arch=c000003e syscall=59 success=yes exit=0 ppid=811 pid=950 auid=4294967295 uid=33 gid=33 euid=33 tty=(none) comm="whoami" exe="/usr/bin/whoami" key="web_exec"\x1dARCH=x86_64 SYSCALL=execve',
        f'type=EXECVE msg=audit({T0 + 250}.100:900): argc=1 a0="whoami"',
        f'type=SYSCALL msg=audit({T0 + 450}.200:950): arch=c000003e syscall=257 success=yes exit=3 ppid=2100 pid=2300 auid=1001 uid=1001 gid=1001 euid=1001 tty=pts0 comm="crontab" exe="/usr/bin/crontab" key="persistence"',
        f'type=PATH msg=audit({T0 + 450}.200:950): item=0 name="/var/spool/cron/crontabs/" inode=1 dev=ca:01',
    ]
    s["host/audit/2026/12/27/000000-c.gz"] = "\n".join(audit)

    # stage 5: stolen role creds used from attacker IP + AccessDenied burst
    recs = [{"eventTime": ct_iso(T0 + 600), "eventName": "ListBuckets", "eventSource": "s3.amazonaws.com",
             "sourceIPAddress": ATTACKER, "userAgent": "aws-cli/2.17",
             "userIdentity": {"type": "AssumedRole", "arn": ROLE_ARN}}]
    for i, name in enumerate(["ListUsers", "ListRoles", "DescribeInstances", "ListSecrets", "ListFunctions",
                              "GetAccountAuthorizationDetails", "ListAccessKeys", "DescribeDBInstances",
                              "ListKeys", "DescribeVpcs", "ListTables"]):
        recs.append({"eventTime": ct_iso(T0 + 610 + i * 5), "eventName": name, "eventSource": "iam.amazonaws.com",
                     "sourceIPAddress": ATTACKER, "errorCode": "AccessDenied",
                     "userIdentity": {"type": "AssumedRole", "arn": ROLE_ARN}})
    s["cloudtrail/AWSLogs/111122223333/CloudTrail/ap-south-1/2026/12/27/x.json.gz"] = json.dumps({"Records": recs})
    return s


def benign_samples():
    s = {}
    s["host/auth/2026/12/27/benign.gz"] = "\n".join([
        f"{iso(T0 + 10)} ip-10-20-1-15 sshd[1]: Failed password for devops from 198.51.100.7 port 1 ssh2",
        f"{iso(T0 + 20)} ip-10-20-1-15 sshd[2]: Accepted password for devops from 198.51.100.7 port 2 ssh2",
    ])
    s["host/nginx/2026/12/27/benign.gz"] = (
        f'198.51.100.7 - - [{nginx_ts(T0 + 30)}] "GET /vulnerabilities/sqli/?id=1&Submit=Submit HTTP/1.1" 200 4100 "-" "Mozilla/5.0"')
    s["host/audit/2026/12/27/benign.gz"] = "\n".join([
        f'type=SYSCALL msg=audit({T0 + 40}.1:10): arch=c000003e syscall=59 success=yes exit=0 auid=4294967295 uid=33 euid=33 comm="ping" exe="/usr/bin/ping" key="web_exec"',
        f'type=EXECVE msg=audit({T0 + 40}.1:10): argc=3 a0="ping" a1="-c" a2="4"',
    ])
    s["cloudtrail/AWSLogs/111122223333/CloudTrail/ap-south-1/2026/12/27/b.json.gz"] = json.dumps({"Records": [
        {"eventTime": ct_iso(T0 + 50), "eventName": "UpdateInstanceInformation", "eventSource": "ssm.amazonaws.com",
         "sourceIPAddress": VICTIM_PUB, "userIdentity": {"type": "AssumedRole", "arn": ROLE_ARN}},
        {"eventTime": ct_iso(T0 + 55), "eventName": "PutObject", "eventSource": "s3.amazonaws.com",
         "sourceIPAddress": "s3.amazonaws.com", "userIdentity": {"type": "AssumedRole", "arn": ROLE_ARN}},
    ]})
    return s


def run(samples):
    with tempfile.TemporaryDirectory() as d:
        events = []
        for key, text in samples.items():
            p = Path(d, key)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(gzip.compress(text.encode()))
            events.extend(parse_bytes(key, p.read_bytes()))
    rules = load_rules(HERE.parent / "rules")
    return events, Engine(rules, {"VICTIM_IPS": f"{VICTIM_PUB},{VICTIM_PRIV}"}).process(events)


class TestRules(unittest.TestCase):
    def test_every_rule_fires_on_attack_chain(self):
        _, alerts = run(attack_samples())
        fired = {a["rule_id"] for a in alerts}
        expected = {"NET-001", "SSH-001", "SSH-002", "WEB-001", "HOST-001", "HOST-002", "HOST-003",
                    "CLOUD-001", "CLOUD-002"}
        self.assertEqual(expected, fired)

    def test_no_duplicate_alert_storms(self):
        _, alerts = run(attack_samples())
        per_rule = {}
        for a in alerts:
            per_rule[a["rule_id"]] = per_rule.get(a["rule_id"], 0) + 1
        self.assertTrue(all(n == 1 for n in per_rule.values()), per_rule)

    def test_benign_activity_is_quiet(self):
        events, alerts = run(benign_samples())
        self.assertGreater(len(events), 0)
        self.assertEqual([], [a["rule_id"] for a in alerts])

    def test_rsyslog_repeated_lines_are_counted(self):
        # 4 real lines + one collapsed line standing for 4 more = 8 failures -> SSH-001
        lines = [f"{iso(T0 + i)} h sshd[9]: Failed password for devops from {ATTACKER} port 1 ssh2" for i in range(4)]
        lines.append(f"{iso(T0 + 30)} h sshd[9]: message repeated 4 times: [ Failed password for devops from {ATTACKER} port 1 ssh2]")
        events, alerts = run({"host/auth/2026/12/27/rep.gz": "\n".join(lines)})
        self.assertEqual(8, sum(1 for e in events if e["event"] == "ssh_failed"))
        self.assertIn("SSH-001", {a["rule_id"] for a in alerts})

    def test_audit_hex_argv_decoded(self):
        from parsers import parse_audit_lines
        ev = parse_audit_lines([
            'type=SYSCALL msg=audit(1.0:1): syscall=59 euid=33 comm="sh" exe="/usr/bin/dash" key="web_exec"',
            'type=EXECVE msg=audit(1.0:1): argc=3 a0="sh" a1="-c" a2=70696E67202D632034203132372E302E302E313B2077686F616D69',
        ])[0]
        self.assertEqual("sh -c ping -c 4 127.0.0.1; whoami", ev["argv"])


if __name__ == "__main__":
    unittest.main()
