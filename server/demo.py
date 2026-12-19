"""Deterministic, fictional activities for an isolated demonstration database."""

import json
import random
from datetime import UTC
from typing import NamedTuple

from .rules import seed_policy, seed_rule


class Scenario(NamedTuple):
    title: str
    severity: str
    tactic: str
    technique: str
    parent: str
    process: str
    weight: int

    @property
    def condition(self):
        return (
            f"evt.name = 'CreateProcess' and ps.name ~= '{self.process}' "
            f"and ps.parent.name ~= '{self.parent}'"
        )


# These intentionally broad examples illustrate the authoring and triage
# workflows. Process names and lineage alone cannot establish intent.
SCENARIOS = (
    Scenario(
        "PowerShell launched by Word",
        "critical",
        "Execution",
        "T1059.001",
        "WINWORD.EXE",
        "powershell.exe",
        3,
    ),
    Scenario(
        "HTML application launched by Outlook",
        "critical",
        "Defense Evasion",
        "T1218.005",
        "OUTLOOK.EXE",
        "mshta.exe",
        2,
    ),
    Scenario(
        "Unusual Rundll32 parent",
        "high",
        "Defense Evasion",
        "T1218.011",
        "EXCEL.EXE",
        "rundll32.exe",
        6,
    ),
    Scenario(
        "Task scheduler launched by script host",
        "high",
        "Persistence",
        "T1053.005",
        "wscript.exe",
        "schtasks.exe",
        5,
    ),
    Scenario(
        "Script host launched by browser",
        "high",
        "Execution",
        "T1059.005",
        "msedge.exe",
        "wscript.exe",
        5,
    ),
    Scenario(
        "Command shell spawned by service",
        "medium",
        "Execution",
        "T1059.003",
        "services.exe",
        "cmd.exe",
        16,
    ),
    Scenario(
        "Archive utility launched from shell",
        "medium",
        "Collection",
        "T1560.001",
        "cmd.exe",
        "7z.exe",
        12,
    ),
    Scenario(
        "Registry utility launched by PowerShell",
        "medium",
        "Defense Evasion",
        "T1112",
        "powershell.exe",
        "reg.exe",
        10,
    ),
    Scenario(
        "Remote desktop client launched from shell",
        "medium",
        "Lateral Movement",
        "T1021.001",
        "cmd.exe",
        "mstsc.exe",
        7,
    ),
    Scenario("Account context query", "low", "Discovery", "T1033", "cmd.exe", "whoami.exe", 16),
    Scenario(
        "System information query", "low", "Discovery", "T1082", "cmd.exe", "systeminfo.exe", 11
    ),
    Scenario(
        "Network configuration query",
        "low",
        "Discovery",
        "T1016",
        "powershell.exe",
        "ipconfig.exe",
        7,
    ),
)

# Group, hostname prefix, endpoint count, policy.
GROUPS = (
    ("Finance", "FIN-WS", 10, 0),
    ("Engineering", "ENG-LT", 15, 1),
    ("Operations", "OPS-WS", 12, 0),
    ("Windows Servers", "SRV-APP", 8, 2),
    ("Research Lab", "LAB-VM", 6, 3),
    ("Field Services", "FLD-LT", 6, 0),
)
POLICIES = (
    ("Default Workstation", 10),
    ("Developer Workstation", 11),
    ("Windows Server", 9),
    ("Research Lab", 12),
)
USERS = ("a.chen", "j.silva", "m.kim", "s.owens", "e.nguyen", "r.patel")
ACTIVITY = (
    ("process", "CreateProcess"),
    ("network", "Connect"),
    ("file", "CreateFile"),
    ("registry", "RegQueryValue"),
    ("module", "LoadModule"),
    ("memory", "VirtualAlloc"),
    ("thread", "CreateThread"),
)


def _inventory(db, stamp):
    rules = [
        seed_rule(
            db,
            s.title,
            s.severity,
            s.tactic,
            s.technique,
            s.condition,
            f"Demo only. Review {s.process} launches from {s.parent}. "
            "Check the process tree and approved application inventory before disposition.",
        )
        for s in SCENARIOS
    ]
    policies = [
        seed_policy(db, name, rules[:size], f"Synthetic alert-only examples for {name}.")
        for name, size in POLICIES
    ]
    hosts = []
    for group, prefix, size, policy in GROUPS:
        group_id = db.execute(
            "INSERT INTO groups(name,policy_id) VALUES(?,?)", (group, policies[policy])
        ).lastrowid
        for number in range(1, size + 1):
            i = len(hosts)
            hostname = f"{prefix}-{number:03}"
            mode = "raw" if i % 3 == 0 else "detections"
            tags = [
                "lab" if policy == 3 else "corporate",
                "server" if policy == 2 else "workstation",
            ]
            notes = (
                "Synthetic example combining raw activity with separately imported alerts."
                if mode == "raw"
                else "Synthetic example of detection-only collection."
            )
            endpoint_id = db.execute(
                """INSERT INTO endpoints(hostname,group_id,policy_id,mode,created,notes,tags,ip,version,os)
                   VALUES(?,?,?,?,?,?,?,?,?,?)""",
                (
                    hostname,
                    group_id,
                    policies[policy],
                    mode,
                    stamp(86400 * 10),
                    notes,
                    json.dumps(tags),
                    f"192.0.2.{10 + i}",
                    "3.1.1",
                    "Windows Server 2022" if policy == 2 else "Windows 11",
                ),
            ).lastrowid
            hosts.append((endpoint_id, hostname, mode, POLICIES[policy][1]))
    return hosts


def _deployments(db, hosts, stamp):
    # Static examples. No simulated polling or refresh after the initial seed.
    from .deployments import get_row, snapshot

    cache = {}
    for eid, _, mode, _ in hosts:
        if mode != "detections" or eid % 5 == 0:
            continue
        scenario = eid % 7
        age = 720 if scenario == 3 else 10 + eid
        db.execute(
            "insert into deployments(endpoint_id,enabled,heartbeat) values(?,?,?)",
            (eid, scenario != 4, stamp(age)),
        )
        item, _ = snapshot(db, get_row(db, eid), cache)
        digest = item["desired_digest"]
        db.execute(
            "insert into offers values(?,?,?,?)",
            (eid, digest, item["policy_id"] if item["enabled"] else None, item["desired_version"]),
        )
        if scenario == 1:
            db.execute(
                "update deployments set error='cache',failed_digest=? where endpoint_id=?",
                (digest, eid),
            )
        elif scenario != 2:
            db.execute(
                "update deployments set observed_digest=? where endpoint_id=?", (digest, eid)
            )
        db.execute(
            "insert into deployment_history(endpoint_id,timestamp,state,detail) values(?,?,?,?)",
            (eid, stamp(age), "demo", "Synthetic deployment example. No live sensor connected."),
        )


def _timeline(rng, hosts):
    # Three hosts have never communicated. Four stopped sending more than a day ago.
    active = list(range(len(hosts) - 7))
    raw = [i for i in active if hosts[i][2] == "raw"]
    for i in range(len(hosts) - 3):
        age = rng.randrange(1800, 21600) if i in active else rng.randrange(108000, 216000)
        yield age, i, 0, rng.randrange(hosts[i][3]), None
    for _ in range(8000):
        # Short daytime bursts and periodic quieter periods.
        hour = rng.choices((6, 16, -1), (1, 1, 9))[0]
        age = int(rng.gauss(hour * 3600, 3200)) if hour > 0 else rng.randrange(180, 7 * 86400)
        yield max(180, age), rng.choice(raw), rng.randrange(len(ACTIVITY)), None, None
    for _ in range(400):
        hour = rng.choices((6, 16, -1), (22, 19, 359))[0]
        age = int(rng.gauss(hour * 3600, 2400)) if hour > 0 else rng.randrange(3600, 7 * 86400)
        i = rng.choice(active + [0] * 6 + [12] * 4 + [27] * 3)
        size = hosts[i][3]
        scenario = rng.choices(range(size), [s.weight for s in SCENARIOS[:size]])[0]
        yield max(1800, age), i, 0, scenario, None
    for age, i, scenario in [
        (1400, 11, 6),
        (960, 46, 11),
        (560, 19, 3),
        (330, 26, 9),
        (146, 38, 5),
        (72, 12, 2),
    ]:
        yield age, i, 0, scenario, None
    # Related activity appears together at the top of both investigation views.
    for age, kind, scenario, lineage in [
        (66, 0, None, ("userinit.exe", "explorer.exe", 1204, 1696)),
        (55, 0, None, ("explorer.exe", "WINWORD.EXE", 1696, 3264)),
        (47, 2, None, ("explorer.exe", "WINWORD.EXE", 1696, 3264)),
        (41, 0, None, ("WINWORD.EXE", "powershell.exe", 3264, 5588)),
        (41, 0, 0, ("WINWORD.EXE", "powershell.exe", 3264, 5588)),
        (39, 1, None, ("WINWORD.EXE", "powershell.exe", 3264, 5588)),
    ]:
        yield age, 0, kind, scenario, lineage


def seed(db, now=None):
    """Populate an empty demo database once, within the caller's transaction."""
    from datetime import datetime, timedelta

    if db.execute("SELECT 1 FROM endpoints LIMIT 1").fetchone():
        return
    now = now or datetime.now(UTC)

    def stamp(age):
        return (
            (now - timedelta(seconds=age)).isoformat(timespec="microseconds").replace("+00:00", "Z")
        )

    rng = random.Random(7311)
    hosts = _inventory(db, stamp)
    _deployments(db, hosts, stamp)
    seen = {}
    for seq, (age, i, kind, rule, lineage) in enumerate(
        sorted(_timeline(rng, hosts), key=lambda row: -row[0]), 1
    ):
        endpoint_id, hostname, _mode, _ = hosts[i]
        scenario = SCENARIOS[rule] if rule is not None else None
        ppid, pid = rng.randrange(100, 300) * 4, rng.randrange(1500, 5000) * 4
        process = rng.choice(("msedge.exe", "OneDrive.exe", "Teams.exe", "OUTLOOK.EXE"))
        parent = "explorer.exe"
        category, name = ACTIVITY[kind]
        severity, tactic, technique, assignee, action = "informational", "", "", "", ""
        status = "New"
        tags = []
        params = {}
        if category == "network":
            params = {"dip": "198.51.100.25", "dport": 443}
        elif category == "file":
            params = {"file_path": r"C:\Users\Public\Documents\Forecast.docx"}
        elif category == "registry":
            params = {"key_name": r"HKEY_CURRENT_USER\Software\Microsoft\Office"}
        elif category == "module":
            params = {"module_path": r"C:\Windows\System32\kernel32.dll"}
        if scenario:
            name, category, severity = scenario.title, "alert", scenario.severity
            parent, process = scenario.parent, scenario.process
            tactic, technique = scenario.tactic, scenario.technique
            tags = ["triage"] if severity in ("critical", "high") else []
            if age >= 120:
                status = rng.choice(
                    (
                        "New",
                        "In progress",
                        "Investigating",
                        "Resolved",
                        "True positive",
                        "Benign positive",
                        "False positive",
                    )
                )
                if status != "New":
                    assignee = "demo"
        if lineage:
            parent, process, ppid, pid = lineage
        timestamp, received = stamp(age), stamp(age - 1)
        username = "EXAMPLE\\" + USERS[i % len(USERS)]
        command = (
            process
            if process != "WINWORD.EXE"
            else r'WINWORD.EXE "C:\Users\Public\Documents\Forecast.docx"'
        )
        raw = {
            "synthetic": True,
            "host": hostname,
            "timestamp": timestamp,
            "seq": seq,
            "name": ACTIVITY[kind][1],
            "category": ACTIVITY[kind][0],
            "params": params,
            "ps": {
                "name": process,
                "pid": pid,
                "ppid": ppid,
                "parent": {"name": parent},
                "cmdline": command,
            },
        }
        if scenario:
            raw["meta"] = {
                "rule.name": name,
                "severity": severity,
                "tactic.name": tactic,
                "technique.id": technique,
            }
        event_id = db.execute(
            """INSERT INTO events(endpoint_id,timestamp,received,category,name,severity,process,parent,
               command_line,username,tactic,technique,action,pid,ppid,status,assignee,tags,raw)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                endpoint_id,
                timestamp,
                received,
                category,
                name,
                severity,
                process,
                parent,
                command,
                username,
                tactic,
                technique,
                action,
                pid,
                ppid,
                status,
                assignee,
                json.dumps(tags),
                json.dumps(raw),
            ),
        ).lastrowid
        if scenario and lineage:
            db.execute(
                "INSERT INTO comments(event_id,username,timestamp,body) VALUES(?,?,?,?)",
                (
                    event_id,
                    "demo",
                    stamp(10),
                    "Check the Word document activity and the connection by PID 5588 in the endpoint timeline.",
                ),
            )
        history = seen.setdefault(endpoint_id, {"first": received, "event": None, "alert": None})
        history["last"] = received
        history["alert" if scenario else "event"] = received
    for endpoint_id, history in seen.items():
        db.execute(
            "UPDATE endpoints SET first_seen=?,last_seen=?,last_event=?,last_alert=? WHERE id=?",
            (history["first"], history["last"], history["event"], history["alert"], endpoint_id),
        )
    for i, age in [(14, 120), (20, 150)]:
        endpoint_id = hosts[i][0]
        db.execute("UPDATE endpoints SET last_failure=? WHERE id=?", (stamp(age), endpoint_id))
        db.execute(
            "INSERT INTO failures(endpoint_id,timestamp,reason) VALUES(?,?,?)",
            (endpoint_id, stamp(age), "Demo import rejected due to invalid event format"),
        )
    db.execute(
        "INSERT INTO audit(timestamp,username,action,detail) VALUES(?,?,?,?)",
        (stamp(0), "demo", "demo.seed", "Generated synthetic data for the isolated demo"),
    )
