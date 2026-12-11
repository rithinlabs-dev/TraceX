"""Reproducible, entirely fictional scenario generator.

Hosts, users and domains are invented (``.invalid`` / ``.test`` / ``example`` names, RFC 5737 documentation
IPs for "external" addresses). Nothing here is real malware or real infrastructure: the "encoded
PowerShell" is a harmless string and the "credential dump" is only a command line in a log row.

The ground-truth file is written by the same code that writes the telemetry, so it is *self-designed*:
it validates internal consistency and robustness to noise/loss, not performance on real attacks.
"""
from __future__ import annotations

import csv
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Optional

from .config import SAMPLE_DIR

ASSETS = [
    # host_id, ip, role, criticality, owner
    ("WS-ALICE-01", "10.10.1.11", "workstation", 2, "alice"),
    ("WS-BOB-02", "10.10.1.12", "workstation", 2, "bob"),
    ("WS-CAROL-03", "10.10.1.13", "workstation", 3, "carol"),
    ("WS-DAVE-04", "10.10.1.14", "workstation", 2, "dave"),
    ("SRV-FILE-01", "10.10.2.21", "file_server", 4, ""),
    ("SRV-APP-01", "10.10.2.22", "app_server", 4, ""),
    ("SRV-DB-01", "10.10.3.31", "database", 5, ""),
    ("SRV-BACKUP-01", "10.10.3.41", "backup_server", 4, ""),
    ("DC-01", "10.10.3.10", "domain_controller", 5, ""),
]
IP = {h: ip for h, ip, *_ in ASSETS}
NO_TELEMETRY = {"SRV-DB-01", "DC-01"}          # hosts that never report events (incomplete telemetry)
BASE_DAYS = [datetime(2026, 3, 7, tzinfo=timezone.utc) + timedelta(days=i) for i in range(3)]
ATTACK_DAY = datetime(2026, 3, 10, tzinfo=timezone.utc)
EVIL_DOMAIN, EVIL_IP = "update-cdn.evil-example.invalid", "198.51.100.77"
DROP_DOMAIN, DROP_IP = "drop-share.evil-example.invalid", "203.0.113.50"
VENDOR_DOMAIN = "telemetry.vendor-example.test"
BENIGN_DOMAINS = ["intranet.corp-example.test", "mail.corp-example.test", "wiki.corp-example.test",
                  "updates.os-vendor.test", "news.site-example.test", "cdn.static-example.test"]


class _Gen:
    def __init__(self, seed: int):
        self.rng = random.Random(seed)
        self.auth: List[dict] = []
        self.dns: List[dict] = []
        self.proc: List[dict] = []
        self.net: List[dict] = []
        self.attack_ids: List[str] = []
        self.n = {"AUTH": 0, "DNS": 0, "PROC": 0, "NET": 0}
        self.pid = 1000

    def _id(self, k: str) -> str:
        self.n[k] += 1
        return f"{k}-{self.n[k]:05d}"

    def next_pid(self) -> int:
        self.pid += self.rng.randint(3, 40)
        return self.pid

    def jitter(self, t: datetime, s: float = 30) -> datetime:
        return t + timedelta(seconds=self.rng.uniform(-s, s))

    # ---- emitters (attack=True marks ground-truth attack events)
    def a(self, t, host, user, ok, src_ip, ltype, attack=False):
        eid = self._id("AUTH")
        self.auth.append(dict(event_id=eid, timestamp=t, host_id=host, username=user,
                              event_outcome="success" if ok else "failure", source_ip=src_ip, logon_type=ltype))
        if attack:
            self.attack_ids.append(eid)
        return eid

    def d(self, t, host, user, domain, answer="", attack=False):
        eid = self._id("DNS")
        self.dns.append(dict(event_id=eid, timestamp=t, host_id=host, username=user, domain=domain,
                             answer_ip=answer))
        if attack:
            self.attack_ids.append(eid)
        return eid

    def p(self, t, host, user, name, parent, pid, ppid, cmd="", attack=False):
        eid = self._id("PROC")
        self.proc.append(dict(event_id=eid, timestamp=t, host_id=host, username=user, process_name=name,
                              parent_process_name=parent, process_id=pid, parent_process_id=ppid, command_line=cmd))
        if attack:
            self.attack_ids.append(eid)
        return eid

    def n_(self, t, reporter, src, dst, port, nbytes=0, attack=False):
        eid = self._id("NET")
        self.net.append(dict(event_id=eid, timestamp=t, host_id=reporter, source_ip=src, destination_ip=dst,
                             destination_port=port, protocol="tcp", bytes_out=nbytes))
        if attack:
            self.attack_ids.append(eid)
        return eid


def _at(day: datetime, h: int, m: int = 0, s: int = 0) -> datetime:
    return day + timedelta(hours=h, minutes=m, seconds=s)


def _benign_day(g: _Gen, day: datetime, scale: float, attack_day: bool = False) -> None:
    r = g.rng
    users = {"WS-ALICE-01": "alice", "WS-BOB-02": "bob", "WS-CAROL-03": "carol", "WS-DAVE-04": "dave"}
    # interactive logons and workday traffic
    for host, user in users.items():
        start = g.jitter(_at(day, 8, 30), 900)
        g.a(start, host, user, True, "", 2)
        if host == "WS-BOB-02" and not attack_day:
            for k in range(2):                                   # typo failures, below burst threshold
                g.a(start - timedelta(seconds=40 + 20 * k), host, user, False, "", 2)
        for _ in range(int(r.randint(6, 10) * scale)):
            t = _at(day, 9) + timedelta(seconds=r.uniform(0, 8 * 3600))
            g.d(t, host, user, r.choice(BENIGN_DOMAINS), "")
        for _ in range(int(r.randint(8, 14) * scale)):
            t = _at(day, 9) + timedelta(seconds=r.uniform(0, 8 * 3600))
            g.n_(t, host, IP[host], IP["DC-01"], r.choice([88, 389]), r.randint(500, 4000))
        for _ in range(int(r.randint(4, 8) * scale)):
            t = _at(day, 9) + timedelta(seconds=r.uniform(0, 8 * 3600))
            g.n_(t, host, IP[host], IP["SRV-FILE-01"], 445, r.randint(2000, 90000))
        if host == "WS-ALICE-01":                                # alice uses the file share daily (baseline)
            ta = g.jitter(_at(day, 11, 30), 600)
            g.a(ta, "SRV-FILE-01", "alice", True, IP[host], 3)
            for k in range(2):
                g.n_(ta - timedelta(seconds=2) + timedelta(milliseconds=300 * k), host, IP[host], IP["SRV-FILE-01"], 445, 8000)
                g.n_(ta - timedelta(seconds=2) + timedelta(milliseconds=300 * k), "SRV-FILE-01", IP[host], IP["SRV-FILE-01"], 445, 8000)
        # normal desktop processes
        pe = g.next_pid()
        g.p(start + timedelta(seconds=5), host, user, "explorer.exe", "userinit.exe", pe, 4)
        for name in ("chrome.exe", "outlook.exe", "teams.exe"):
            g.p(g.jitter(start + timedelta(minutes=2), 60), host, user, name, "explorer.exe", g.next_pid(), pe)
    # carol (IT admin) uses PowerShell under explorer and RDPs to servers: baseline admin behaviour
    pe = g.next_pid()
    g.p(_at(day, 10, 5), "WS-CAROL-03", "carol", "powershell.exe", "explorer.exe", pe, 4, "powershell.exe Get-Service")
    for srv in ("SRV-APP-01", "SRV-FILE-01"):
        t = g.jitter(_at(day, 14, 0), 1800)
        g.a(t, srv, "carol", True, IP["WS-CAROL-03"], 10)
        for k in range(3):
            g.n_(t - timedelta(seconds=20) + timedelta(seconds=k), "WS-CAROL-03", IP["WS-CAROL-03"], IP[srv], 3389, 9000)
            g.n_(t - timedelta(seconds=20) + timedelta(seconds=k), srv, IP["WS-CAROL-03"], IP[srv], 3389, 9000)
    # nightly backup job: BACKUP -> FILE SMB as svc_backup, 7z staging on BACKUP
    nb = _at(day, 1, 0) + timedelta(seconds=r.uniform(0, 600))
    g.a(nb, "SRV-FILE-01", "svc_backup", True, IP["SRV-BACKUP-01"], 3)
    for k in range(int(8 * scale) + 2):
        g.n_(nb + timedelta(seconds=5 + 20 * k), "SRV-BACKUP-01", IP["SRV-BACKUP-01"], IP["SRV-FILE-01"], 445, 400000)
        g.n_(nb + timedelta(seconds=5 + 20 * k), "SRV-FILE-01", IP["SRV-BACKUP-01"], IP["SRV-FILE-01"], 445, 400000)
    pb = g.next_pid()
    g.p(nb + timedelta(seconds=30), "SRV-BACKUP-01", "svc_backup", "7z.exe", "backupsvc.exe", pb, 700,
        "7z.exe a D:\\backup\\nightly.7z \\\\SRV-FILE-01\\share")
    # app -> db traffic every ~10 min; app service account logon
    g.a(_at(day, 0, 5), "SRV-APP-01", "svc_app", True, "", 5)
    t = _at(day, 0, 0)
    while t < day + timedelta(days=1):
        g.n_(g.jitter(t, 20), "SRV-APP-01", IP["SRV-APP-01"], IP["SRV-DB-01"], 1433, r.randint(1000, 20000))
        t += timedelta(minutes=10)
    # periodic benign single-host telemetry domain on BACKUP (present in baseline => must not be flagged)
    t = _at(day, 0, 7)
    while t < day + timedelta(days=1):
        g.d(g.jitter(t, 5), "SRV-BACKUP-01", "svc_backup", VENDOR_DOMAIN, "")
        t += timedelta(minutes=30)


def _attack_day(g: _Gen, day: datetime) -> None:
    r = g.rng
    A, F, P, B = "WS-ALICE-01", "SRV-FILE-01", "SRV-APP-01", "SRV-BACKUP-01"
    # 09:12 phishing-style chain on ALICE
    t0 = _at(day, 9, 12)
    po, pw, pps = g.next_pid(), g.next_pid(), g.next_pid()
    g.p(t0, A, "alice", "outlook.exe", "explorer.exe", po, 4, attack=False)
    g.p(t0 + timedelta(seconds=14), A, "alice", "winword.exe", "outlook.exe", pw, po, attack=True)
    g.p(t0 + timedelta(seconds=22), A, "alice", "powershell.exe", "winword.exe", pps, pw,
        "powershell.exe -nop -w hidden -enc VABFAFMAVAA=", attack=True)
    # DNS beaconing ~60 s
    t = t0 + timedelta(seconds=40)
    for _ in range(40):
        g.d(g.jitter(t, 4), A, "alice", EVIL_DOMAIN, EVIL_IP, attack=True)
        t += timedelta(seconds=60)
    # 09:25 credential dumping
    pd = g.next_pid()
    g.p(_at(day, 9, 25), A, "alice", "procdump.exe", "powershell.exe", pd, pps,
        "procdump.exe -ma lsass.exe C:\\Temp\\l.dmp", attack=True)
    # 10:02 ALICE -> FILE as svc_backup, SMB, psexesvc under services.exe
    t = _at(day, 10, 2)
    g.a(t, F, "svc_backup", True, IP[A], 3, attack=True)
    for k in range(4):
        g.n_(t - timedelta(seconds=2) + timedelta(milliseconds=300 * k), A, IP[A], IP[F], 445, 15000, attack=True)
        g.n_(t - timedelta(seconds=2) + timedelta(milliseconds=300 * k), F, IP[A], IP[F], 445, 15000, attack=True)
    sv = g.next_pid()
    g.p(t + timedelta(seconds=9), F, "svc_backup", "psexesvc.exe", "services.exe", sv, 640, attack=True)
    g.p(t + timedelta(seconds=15), F, "svc_backup", "cmd.exe", "psexesvc.exe", g.next_pid(), sv, "cmd.exe /c whoami",
        attack=True)
    # benign near-miss: alice's own logon to FILE from her (compromised) workstation, ~09:50
    t = _at(day, 9, 50)
    g.a(t, F, "alice", True, IP[A], 3)
    for k in range(2):
        g.n_(t - timedelta(seconds=2) + timedelta(milliseconds=300 * k), A, IP[A], IP[F], 445, 8000)
        g.n_(t - timedelta(seconds=2) + timedelta(milliseconds=300 * k), F, IP[A], IP[F], 445, 8000)
    # benign near-miss: bob first-time RDP to APP at 11:00
    t = _at(day, 11, 0)
    g.a(t, P, "bob", True, IP["WS-BOB-02"], 10)
    for k in range(3):
        g.n_(t - timedelta(seconds=5) + timedelta(milliseconds=300 * k), "WS-BOB-02", IP["WS-BOB-02"], IP[P], 3389, 9000)
        g.n_(t - timedelta(seconds=5) + timedelta(milliseconds=300 * k), P, IP["WS-BOB-02"], IP[P], 3389, 9000)
    # 10:41 FILE -> APP RDP as network flows only (APP-side auth event missing); follow-up processes on APP
    t = _at(day, 10, 41)
    for k in range(5):
        g.n_(t + timedelta(seconds=2 * k), F, IP[F], IP[P], 3389, 20000, attack=True)
        g.n_(t + timedelta(seconds=2 * k), P, IP[F], IP[P], 3389, 20000, attack=True)
    pa = g.next_pid()
    g.p(t + timedelta(seconds=40), P, "svc_backup", "cmd.exe", "svchost.exe", pa, 800, "cmd.exe /c dir \\\\SRV-APP-01\\c$",
        attack=True)
    g.p(t + timedelta(minutes=2), P, "svc_backup", "7z.exe", "cmd.exe", g.next_pid(), pa,
        "7z.exe a C:\\Windows\\Temp\\s.7z C:\\data\\*", attack=True)
    # 10:44 five failed svc_backup logons APP -> BACKUP
    t = _at(day, 10, 44)
    for k in range(5):
        g.a(t + timedelta(seconds=7 * k), B, "svc_backup", False, IP[P], 3, attack=True)
        g.n_(t + timedelta(seconds=7 * k), P, IP[P], IP[B], 445, 600, attack=True)
    # 11:10 exfiltration-style transfers from APP
    t = _at(day, 11, 10)
    g.d(t - timedelta(seconds=20), P, "svc_backup", DROP_DOMAIN, DROP_IP, attack=True)
    g.n_(t, P, IP[P], DROP_IP, 443, 120_000_000, attack=True)
    g.n_(t + timedelta(minutes=3), P, IP[P], DROP_IP, 443, 60_000_000, attack=True)


def _write_csv(path: Path, rows: List[dict], cols: List[str]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        for r in rows:
            w.writerow({c: r.get(c, "") for c in cols})


def _iso_z(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def generate(seed: int = 42, telemetry_loss: float = 0.0, benign_scale: float = 1.0,
             out_dir: Optional[Path] = None, inject_malformed: bool = True) -> Dict:
    """Generate the scenario. Returns ground truth; writes files when ``out_dir`` is given.

    ``telemetry_loss`` randomly deletes that fraction of *all* events (benign and attack) to simulate
    collection gaps; ground-truth event lists are restricted to the events that remain.
    """
    g = _Gen(seed)
    for day in BASE_DAYS:
        _benign_day(g, day, benign_scale)
    _benign_day(g, ATTACK_DAY, benign_scale, attack_day=True)
    _attack_day(g, ATTACK_DAY)

    # missing telemetry hosts: DB and DC never report, and have no events of their own by construction.
    if telemetry_loss > 0:
        lr = random.Random(seed * 7919 + 13)
        keep = lambda rows: [x for x in rows if lr.random() >= telemetry_loss]  # noqa: E731
        g.auth, g.dns, g.proc, g.net = keep(g.auth), keep(g.dns), keep(g.proc), keep(g.net)
    alive = {x["event_id"] for rows in (g.auth, g.dns, g.proc, g.net) for x in rows}
    attack_ids = sorted(i for i in g.attack_ids if i in alive)

    truth = dict(
        scenario="TraceX synthetic scenario v1 (fictional)", seed=seed, telemetry_loss=telemetry_loss,
        attack_event_ids=attack_ids,
        compromised_hosts=["WS-ALICE-01", "SRV-FILE-01", "SRV-APP-01"],
        confirmed_hosts_expected=["WS-ALICE-01", "SRV-FILE-01"],
        probable_hosts_expected=["SRV-APP-01"],
        entry_point="WS-ALICE-01",
        lateral_edges=[["WS-ALICE-01", "SRV-FILE-01"], ["SRV-FILE-01", "SRV-APP-01"]],
        attempted_edges=[["SRV-APP-01", "SRV-BACKUP-01"]],
        benign_remote_logons=[["WS-CAROL-03", "SRV-APP-01"], ["WS-CAROL-03", "SRV-FILE-01"],
                              ["SRV-BACKUP-01", "SRV-FILE-01"], ["WS-BOB-02", "SRV-APP-01"],
                              ["WS-ALICE-01", "SRV-FILE-01"]],
        expected_techniques_observed=["T1059.001", "T1003.001", "T1021.002", "T1569.002", "T1560.001"],
        expected_techniques_inferred=["T1071", "T1021.001", "T1566.001", "T1110"],
        next_targets=["SRV-BACKUP-01", "DC-01"],
        notes=("Ground truth is authored together with the generator. Next-target truth is a designed "
               "sanity check, not independent validation. SRV-DB-01 and DC-01 emit no telemetry."),
    )

    if out_dir is not None:
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        # --- auth.csv: ISO-8601 'Z' timestamps; optional injected malformed rows
        auth_rows = [dict(x, timestamp=_iso_z(x["timestamp"])) for x in g.auth]
        auth_rows.sort(key=lambda x: x["timestamp"])
        if inject_malformed:
            auth_rows += [
                dict(event_id="AUTH-BAD-1", timestamp="not-a-time", host_id="SRV-FILE-01", username="bob",
                     event_outcome="success", source_ip="10.10.1.12", logon_type=3),
                dict(event_id="AUTH-BAD-2", timestamp="2026-03-09T12:00:00Z", host_id="SRV-APP-01", username="",
                     event_outcome="success", source_ip="10.10.1.12", logon_type=3),
                dict(event_id="AUTH-BAD-3", timestamp="2026-03-09T12:01:00Z", host_id="SRV-APP-01", username="bob",
                     event_outcome="", source_ip="10.10.1.12", logon_type=3),
                dict(event_id="AUTH-BAD-4", timestamp="2026-03-09T12:02:00Z", host_id="SRV-APP-01", username="bob",
                     event_outcome="success", source_ip="999.1.1.1", logon_type=3),
            ]
        _write_csv(out / "auth_events.csv", auth_rows,
                   ["event_id", "timestamp", "host_id", "username", "event_outcome", "source_ip", "logon_type"])
        # --- dns.csv: space-separated timestamps with explicit +00:00 offset
        dns_rows = sorted((dict(x, timestamp=x["timestamp"].strftime("%Y-%m-%d %H:%M:%S+00:00")) for x in g.dns),
                          key=lambda x: x["timestamp"])
        _write_csv(out / "dns_queries.csv", dns_rows,
                   ["event_id", "timestamp", "host_id", "username", "domain", "answer_ip"])
        # --- process.json: +05:30 offsets, vendor-style alias keys, full Windows paths
        ist = timezone(timedelta(hours=5, minutes=30))
        prows = []
        for x in sorted(g.proc, key=lambda x: x["timestamp"]):
            prows.append({
                "id": x["event_id"], "time": x["timestamp"].astimezone(ist).isoformat(),
                "computer": x["host_id"], "user": x["username"], "pid": x["process_id"],
                "ppid": x["parent_process_id"],
                "image": "C:\\Windows\\System32\\" + x["process_name"],
                "parent_image": ("C:\\Windows\\System32\\" + x["parent_process_name"]) if x["parent_process_name"] else None,
                "cmdline": x["command_line"] or None})
        (out / "process_events.json").write_text(json.dumps(prows, indent=1), encoding="utf-8")
        # --- network.json: epoch seconds and alias keys
        nrows = [{"id": x["event_id"], "ts": int(x["timestamp"].timestamp()), "host": x["host_id"],
                  "src_ip": x["source_ip"], "dst_ip": x["destination_ip"], "dst_port": x["destination_port"],
                  "proto": x["protocol"], "bytes_out": x["bytes_out"]}
                 for x in sorted(g.net, key=lambda x: x["timestamp"])]
        (out / "network_connections.json").write_text(json.dumps(nrows, indent=1), encoding="utf-8")
        with open(out / "assets.csv", "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["host_id", "ip", "role", "criticality", "owner"])
            for h, ip, role, crit, owner in ASSETS:
                w.writerow([h, ip, role, crit, owner])
        (out / "ground_truth.json").write_text(json.dumps(truth, indent=2), encoding="utf-8")
    return truth


if __name__ == "__main__":
    generate(out_dir=SAMPLE_DIR)
