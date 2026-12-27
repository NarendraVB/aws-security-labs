"""Normalise raw lab logs into flat event dicts.

Every event has at least: source, ts (epoch seconds, float), raw.
Sources: auth, audit, nginx, cloudtrail, vpcflow.
"""
from __future__ import annotations

import gzip
import json
import re
from datetime import datetime, timezone
from urllib.parse import unquote_plus

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _iso_to_epoch(s: str) -> float:
    s = s.replace("Z", "+00:00")
    return datetime.fromisoformat(s).timestamp()


def flatten(obj, prefix=""):
    out = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.update(flatten(v, f"{prefix}{k}."))
    else:
        out[prefix[:-1]] = obj
    return out


# ---------------------------------------------------------------------------
# /var/log/auth.log
# ---------------------------------------------------------------------------
_SYSLOG_RFC3339 = re.compile(r"^(\d{4}-\d\d-\d\dT\S+)\s+(\S+)\s+([\w\-./]+?)(?:\[(\d+)\])?:\s?(.*)$")
_SYSLOG_BSD = re.compile(r"^(\w{3}\s+\d+\s\d\d:\d\d:\d\d)\s+(\S+)\s+([\w\-./]+?)(?:\[(\d+)\])?:\s?(.*)$")

_SSH_FAILED = re.compile(r"Failed (?:password|publickey) for (invalid user )?(\S+) from (\S+) port (\d+)")
_SSH_INVALID = re.compile(r"Invalid user (\S+) from (\S+) port (\d+)")
_SSH_ACCEPTED = re.compile(r"Accepted (password|publickey) for (\S+) from (\S+) port (\d+)")
_USERADD = re.compile(r"new user: name=([^,]+)")
_REPEATED = re.compile(r"^message repeated (\d+) times: \[(.*)\]\s*$")
_SUDO = re.compile(r"^\s*(\S+) : .*?COMMAND=(.*)$")


def parse_auth(line: str, year: int | None = None) -> dict | None:
    m = _SYSLOG_RFC3339.match(line)
    if m:
        ts = _iso_to_epoch(m.group(1))
    else:
        m = _SYSLOG_BSD.match(line)
        if not m:
            return None
        year = year or datetime.now(timezone.utc).year
        ts = datetime.strptime(f"{year} {m.group(1)}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp()

    host, program, pid, msg = m.group(2), m.group(3), m.group(4), m.group(5)
    repeat = 1
    if (r := _REPEATED.match(msg)):  # rsyslog: "message repeated 2 times: [ ... ]"
        repeat, msg = int(r.group(1)), r.group(2).strip()
    ev = {"source": "auth", "ts": ts, "host": host, "program": program, "pid": pid,
          "message": msg, "event": "other", "repeat": repeat, "raw": line}

    if (f := _SSH_FAILED.search(msg)):
        ev.update(event="ssh_failed", invalid_user=bool(f.group(1)), user=f.group(2),
                  src_ip=f.group(3), src_port=int(f.group(4)))
    elif (f := _SSH_ACCEPTED.search(msg)):
        ev.update(event="ssh_accepted", auth_method=f.group(1), user=f.group(2),
                  src_ip=f.group(3), src_port=int(f.group(4)))
    elif (f := _SSH_INVALID.search(msg)):
        ev.update(event="ssh_invalid_user", user=f.group(1), src_ip=f.group(2))
    elif program == "useradd" and (f := _USERADD.search(msg)):
        ev.update(event="user_created", new_user=f.group(1).strip())
    elif program == "sudo" and (f := _SUDO.search(msg)):
        ev.update(event="sudo_command", user=f.group(1), command=f.group(2).strip())
    return ev


# ---------------------------------------------------------------------------
# /var/log/audit/audit.log  (SYSCALL + EXECVE records joined by event id)
# ---------------------------------------------------------------------------
_AUDIT_HDR = re.compile(r"^type=(\S+) msg=audit\((\d+\.\d+):(\d+)\):\s*(.*)$")
_KV = re.compile(r'(\w+)=("[^"]*"|\S+)')


def _audit_value(v: str, hex_ok: bool) -> str:
    if v.startswith('"') and v.endswith('"'):
        return v[1:-1]
    if hex_ok and re.fullmatch(r"(?:[0-9A-F]{2})+", v):
        try:
            return bytes.fromhex(v).decode("utf-8", "replace")
        except ValueError:
            pass
    return v


def parse_audit_lines(lines) -> list[dict]:
    """auditd writes several records per event; group them by serial number."""
    groups: dict[str, dict] = {}
    order: list[str] = []
    for line in lines:
        line = line.split("\x1d", 1)[0].strip()  # drop ENRICHED-format suffix
        m = _AUDIT_HDR.match(line)
        if not m:
            continue
        rtype, ts, serial, body = m.group(1), float(m.group(2)), m.group(3), m.group(4)
        if serial not in groups:
            groups[serial] = {"source": "audit", "ts": ts, "serial": serial, "types": [], "raw": []}
            order.append(serial)
        g = groups[serial]
        g["types"].append(rtype)
        g["raw"].append(line)
        kv = {k: v for k, v in _KV.findall(body)}
        if rtype == "SYSCALL":
            for k in ("syscall", "success", "uid", "euid", "auid", "pid", "ppid", "tty"):
                if k in kv:
                    g[k] = _audit_value(kv[k], False)
            g["comm"] = _audit_value(kv.get("comm", ""), True)
            g["exe"] = _audit_value(kv.get("exe", ""), True)
            key = kv.get("key", "(null)")
            g["key"] = None if key == "(null)" else _audit_value(key, True)
        elif rtype == "EXECVE":
            argc = int(kv.get("argc", "0"))
            g["argv"] = " ".join(_audit_value(kv.get(f"a{i}", ""), True) for i in range(argc))
        elif rtype == "PATH" and "name" in kv:
            g.setdefault("paths", []).append(_audit_value(kv["name"], True))

    events = []
    for s in order:
        g = groups[s]
        if "SYSCALL" not in g["types"]:
            continue
        g["raw"] = "\n".join(g["raw"])
        if "paths" in g:
            g["paths"] = ",".join(g["paths"])
        events.append(g)
    return events


# ---------------------------------------------------------------------------
# nginx combined access log
# ---------------------------------------------------------------------------
_NGINX = re.compile(
    r'^(\S+) \S+ (\S+) \[([^\]]+)\] "(\S+) (\S+)(?: (\S+))?" (\d{3}) (\d+|-) "([^"]*)" "([^"]*)"'
)


def parse_nginx(line: str) -> dict | None:
    m = _NGINX.match(line)
    if not m:
        return None
    ts = datetime.strptime(m.group(3), "%d/%b/%Y:%H:%M:%S %z").timestamp()
    uri = m.group(5)
    return {
        "source": "nginx", "ts": ts, "src_ip": m.group(1), "user": m.group(2),
        "method": m.group(4), "uri": uri, "uri_decoded": unquote_plus(uri),
        "status": int(m.group(7)), "bytes": 0 if m.group(8) == "-" else int(m.group(8)),
        "referrer": m.group(9), "user_agent": m.group(10), "raw": line,
    }


# ---------------------------------------------------------------------------
# CloudTrail (S3 delivery: {"Records": [...]})
# ---------------------------------------------------------------------------

def parse_cloudtrail(doc: dict) -> list[dict]:
    out = []
    for rec in doc.get("Records", []):
        ev = flatten(rec)
        ev["source"] = "cloudtrail"
        ev["ts"] = _iso_to_epoch(rec["eventTime"])
        ev["raw"] = json.dumps(rec)[:2000]
        out.append(ev)
    return out


# ---------------------------------------------------------------------------
# VPC Flow Logs (default v2 format, space separated, header line first)
# ---------------------------------------------------------------------------
_FLOW_FIELDS = ["version", "account_id", "interface_id", "srcaddr", "dstaddr", "srcport",
                "dstport", "protocol", "packets", "bytes", "start", "end", "action", "log_status"]


def parse_vpcflow(line: str) -> dict | None:
    parts = line.split()
    if len(parts) != len(_FLOW_FIELDS) or parts[0] == "version":
        return None
    ev = dict(zip(_FLOW_FIELDS, parts))
    if ev["log_status"] != "OK":
        return None
    for k in ("srcport", "dstport", "protocol", "packets", "bytes", "start", "end"):
        ev[k] = int(ev[k])
    ev.update(source="vpcflow", ts=float(ev["start"]), raw=line)
    return ev


# ---------------------------------------------------------------------------
# File dispatch by S3 key / local path
# ---------------------------------------------------------------------------

def _unwrap(line: str) -> str:
    """Fluent Bit without log_key writes {"date":..,"log":".."}; accept both."""
    if line.startswith("{") and '"log"' in line:
        try:
            return json.loads(line).get("log", line)
        except json.JSONDecodeError:
            pass
    return line


def detect_source(path: str) -> str | None:
    p = path.replace("\\", "/")
    for marker, src in (("/host/auth/", "auth"), ("/host/audit/", "audit"), ("/host/nginx/", "nginx"),
                        ("cloudtrail/", "cloudtrail"), ("vpcflow/", "vpcflow")):
        if marker in p or p.startswith(marker.lstrip("/")):
            return src
    return None


def parse_bytes(path: str, data: bytes, source: str | None = None) -> list[dict]:
    if path.endswith(".gz") or data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)
    text = data.decode("utf-8", "replace")
    source = source or detect_source(path)
    if source == "cloudtrail":
        return parse_cloudtrail(json.loads(text))
    lines = [_unwrap(l) for l in text.splitlines() if l.strip()]
    if source == "audit":
        return parse_audit_lines(lines)
    fn = {"auth": parse_auth, "nginx": parse_nginx, "vpcflow": parse_vpcflow}.get(source)
    if not fn:
        return []
    out = []
    for e in (fn(l) for l in lines):
        if e:
            # a collapsed "message repeated N times" line stands for N real events
            out.extend([e] + [dict(e) for _ in range(e.get("repeat", 1) - 1)])
    return out
