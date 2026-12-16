"""Deterministic synthetic office, network and honeypot baseline telemetry."""
import hashlib
import json
import random
from datetime import datetime, timedelta, timezone

from .records import UCES_FIELDS, canonical_ip

R = random.Random(2026)
UTC, IST = timezone.utc, timezone(timedelta(hours=5, minutes=30))
T0, DAYS = datetime(2026, 10, 27, 18, 30, tzinfo=UTC), 3  # 2026-10-28 00:00 IST, Wed-Fri
EVENTS = []


def iso(t):
    return t.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def emit(source, key, t, raw, **f):
    f.update(event_id=hashlib.sha256(f"{source}|{key}".encode()).hexdigest(), event_time=iso(t),
             ingest_time=iso(t + timedelta(seconds=R.uniform(0.2, 3))), source=source,
             raw=json.dumps(raw, separators=(",", ":")))
    for k in ("src_ip", "dst_ip"):
        if f.get(k):
            f[k] = canonical_ip(f[k])
    EVENTS.append((t, {k: f[k] for k in UCES_FIELDS if f.get(k) is not None}))


def busy(t):  # 0..1: how active office users are (IST office hours, lunch dip, nobody at night)
    h = t.astimezone(IST).hour
    return 0 if h < 8 or h > 22 else 0.3 if h in (8, 20, 21, 22) else 0.5 if h in (13, 19) else 1


def hours():
    return (T0 + timedelta(hours=i) for i in range(DAYS * 24))


def times(hour, n):
    return sorted(hour + timedelta(seconds=R.uniform(0, 3600)) for _ in range(max(0, n)))


HOSTS = [  # computer name, user, IPv4, IPv6
    ("DEMO-WORKSTATION-01", "demo.user01", "192.168.10.21", "2001:db8:abcd:1::21"),
    ("DEMO-LAPTOP-02", "demo.user02", "192.168.10.22", None),
    ("DEMO-FINANCE-03", "demo.user03", "192.168.10.23", None),
    ("DEMO-WORKSTATION-04", "demo.user04", "192.168.10.24", "2001:db8:abcd:1::24"),
]

# ---------------------------------------------------------------- endpoint (Winlogbeat)
S32 = "C:\\Windows\\System32\\"
EXPLORER, SVCHOST, SERVICES, CMD = "C:\\Windows\\explorer.exe", S32 + "svchost.exe", S32 + "services.exe", S32 + "cmd.exe"
CHROME = "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"
CODE = "C:\\Users\\{u}\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe"
OFFICE = "C:\\Program Files\\Microsoft Office\\root\\Office16\\"
DEFENDER = "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.25090.3009-0\\"
USER_PROCS = [  # weight, parent, process, command line ({u} user, {n} number)
    (30, CHROME, CHROME, '"{exe}" --type=renderer --lang=en-US --renderer-client-id={n} /prefetch:1'),
    (6, EXPLORER, CHROME, '"{exe}"'),
    (6, CODE, CODE, '"{exe}" --type=utility --utility-sub-type=node.mojom.NodeService --lang=en-US'),
    (4, CODE, "C:\\Program Files\\Git\\cmd\\git.exe", "git status -z -uall"),
    (2, CODE, "C:\\Program Files\\Git\\cmd\\git.exe", "git fetch --prune"),
    (2, CODE, "C:\\Users\\{u}\\AppData\\Local\\Programs\\Python\\Python313\\python.exe", "python -m pytest -q"),
    (3, EXPLORER, OFFICE + "OUTLOOK.EXE", '"{exe}"'),
    (3, EXPLORER, OFFICE + "WINWORD.EXE", '"{exe}" /n "C:\\Users\\{u}\\Documents\\Meeting notes {n}.docx"'),
    (3, EXPLORER, OFFICE + "EXCEL.EXE", '"{exe}" "C:\\Users\\{u}\\Documents\\Budget FY26.xlsx"'),
    (4, EXPLORER, "C:\\Program Files\\WindowsApps\\MSTeams_25290.205.4069.4894_x64__8wekyb3d8bbwe\\ms-teams.exe", '"{exe}"'),
    (3, EXPLORER, S32 + "notepad.exe", '"{exe}" C:\\Users\\{u}\\Desktop\\todo.txt'),
    (2, EXPLORER, CMD, '"{exe}"'),
    (2, CMD, S32 + "ipconfig.exe", "ipconfig /all"),
    (1, CMD, S32 + "PING.EXE", "ping -n 4 192.168.10.1"),
    (3, SVCHOST, S32 + "RuntimeBroker.exe", "{exe} -Embedding"),
    (2, EXPLORER, "C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe", '"{exe}" /background'),
]
SYSTEM_PROCS = [
    (6, SVCHOST, S32 + "taskhostw.exe", "taskhostw.exe"),
    (5, SVCHOST, S32 + "wbem\\WmiPrvSE.exe", "{exe} -Embedding"),
    (4, SERVICES, SVCHOST, "{exe} -k netsvcs -p -s Schedule"),
    (4, SVCHOST, S32 + "SearchProtocolHost.exe", '"{exe}" Global\\UsGthrFltPipeMssGthrPipe{n}'),
    (3, SVCHOST, S32 + "usoclient.exe", "{exe} StartScan"),
    (3, SVCHOST, S32 + "conhost.exe", "\\??\\{exe} 0xffffffff -ForceV1"),
    (2, DEFENDER + "MsMpEng.exe", DEFENDER + "MpCmdRun.exe", '"{exe}" SignaturesUpdateService -ScheduleJob -RestrictPrivileges'),
]
RECORD = {}


def winlog(t, host, who, eid, exe, pid, parent=None, ppid=None, cmd=None):
    name, start, system = host[0], eid == "4688", who.endswith("$")
    RECORD[name] = RECORD.get(name, 4_900_000) + R.randint(1, 30)  # other Security events land in between
    data = {"SubjectUserSid": "S-1-5-18" if system else f"S-1-5-21-3623811015-3361044348-30300820-{1001 + HOSTS.index(host)}",
            "SubjectUserName": who, "SubjectDomainName": "WORKGROUP" if system else name,
            "SubjectLogonId": "0x3e7" if system else "0x2b5c1f"}
    if start:
        data.update(NewProcessId=hex(pid), NewProcessName=exe, TokenElevationType="%%1936" if system else "%%1938",
                    ProcessId=hex(ppid), CommandLine=cmd, TargetUserSid="S-1-0-0", TargetUserName="-",
                    TargetDomainName="-", TargetLogonId="0x0", ParentProcessName=parent,
                    MandatoryLabel="S-1-16-16384" if system else "S-1-16-8192")
    else:
        data.update(Status="0x0", ProcessId=hex(pid), ProcessName=exe)
    raw = {"@timestamp": iso(t), "agent": {"type": "winlogbeat", "version": "9.5.4"}, "ecs": {"version": "8.17.0"},
           "host": {"name": name.lower()},
           "event": {"code": eid, "kind": "event", "provider": "Microsoft-Windows-Security-Auditing",
                     "action": "created-process" if start else "exited-process", "category": ["process"],
                     "type": ["start" if start else "end"], "outcome": "success"},
           "winlog": {"channel": "Security", "provider_name": "Microsoft-Windows-Security-Auditing",
                      "computer_name": name, "record_id": RECORD[name], "event_id": eid,
                      "task": "Process Creation" if start else "Process Termination",
                      "keywords": ["Audit Success"], "event_data": data}}
    emit("endpoint", f"{name}|{RECORD[name]}", t, raw, host=name, event_type="process_start" if start else "process_end",
         outcome="success", user=who, process=exe, parent_process=parent, command_line=cmd)


def endpoint():
    for host in HOSTS:
        name, user = host[0], host[1]
        for h in hours():
            for procs, n, who in ((USER_PROCS, round(20 * busy(h) * R.uniform(0.6, 1.4)), user),
                                  (SYSTEM_PROCS, R.randint(2, 8), name + "$")):
                for t in times(h, n):
                    _, parent, exe, cmd = R.choices(procs, [p[0] for p in procs])[0]
                    exe, parent, pid = exe.format(u=user), parent.format(u=user), R.randrange(1000, 40000, 4)
                    winlog(t, host, who, "4688", exe, pid, parent, R.randrange(1000, 40000, 4),
                           cmd.format(exe=exe, u=user, n=R.randint(1, 99)))
                    winlog(t + timedelta(seconds=R.lognormvariate(4, 2)), host, who, "4689", exe, pid)


# ---------------------------------------------------------------- network (Suricata eve.json via Filebeat)
SENSOR, GW, FILESRV = "IDS-SENSOR-01", "192.168.10.1", "192.168.10.5"
FINGERPRINT, OFFSET = hashlib.sha256(b"suricata-eve").hexdigest(), [0]
SITES = [  # domain, weight, resolves into, transport
    ("www.google.com", 10, "142.250.183.", "quic"), ("mail.google.com", 6, "142.250.182.", "quic"),
    ("www.youtube.com", 6, "142.250.193.", "quic"), ("fonts.gstatic.com", 3, "142.250.77.", "quic"),
    ("chatgpt.com", 5, "104.18.37.", "quic"), ("outlook.office365.com", 8, "52.98.207.", "tls"),
    ("login.microsoftonline.com", 5, "20.190.159.", "tls"), ("teams.microsoft.com", 6, "52.113.194.", "tls"),
    ("graph.microsoft.com", 4, "20.190.151.", "tls"), ("github.com", 5, "140.82.112.", "tls"),
    ("api.github.com", 3, "140.82.113.", "tls"), ("stackoverflow.com", 3, "104.18.32.", "tls"),
    ("pypi.org", 2, "151.101.0.", "tls"), ("files.pythonhosted.org", 2, "151.101.64.", "tls"),
    ("en.wikipedia.org", 2, "103.102.166.", "tls"), ("www.linkedin.com", 2, "13.107.42.", "tls"),
    ("web.whatsapp.com", 3, "157.240.16.", "tls"), ("cdn.jsdelivr.net", 2, "104.16.89.", "tls"),
]
BACKGROUND = [  # Windows' own traffic, any hour
    ("settings-win.data.microsoft.com", 1, "20.42.65.", "tls"), ("v10.events.data.microsoft.com", 1, "20.189.173.", "tls"),
    ("ctldl.windowsupdate.com", 1, "23.53.123.", "http"), ("ocsp.digicert.com", 1, "192.229.211.", "http"),
    ("www.msftconnecttest.com", 1, "13.107.4.", "http"), ("time.windows.com", 1, "168.61.215.", "ntp"),
]
HTTP = {"ctldl.windowsupdate.com": ("/msdownload/update/v3/static/trustedr/en/authrootstl.cab", "Microsoft-CryptoAPI/10.0"),
        "ocsp.digicert.com": ("/MFEwTzBNMEswSTAJBgUrDgMCGgUABBSAUQYBMq2awn1Rh6Doh%2FsBYgFV7gQUA95QNVbRTLtm8KPiGxvDl7I90VUCEAJ0LqoXyo4hxxe7H%2Fz9DKA%3D", "Microsoft-CryptoAPI/10.0"),
        "www.msftconnecttest.com": ("/connecttest.txt", "Microsoft NCSI")}


def ist(t):
    return t.astimezone(IST).strftime("%Y-%m-%dT%H:%M:%S.%f%z")


def eve(t, fid, event_type, src, sport, dst, dport, proto, **extra):
    e = {"timestamp": ist(t), "flow_id": fid, "in_iface": "\\Device\\NPF_{6B1F0E7A-3C2D-4E8F-9A1B-5D7C2E4F6A80}",
         "event_type": event_type, "src_ip": src, "src_port": sport, "dest_ip": dst, "dest_port": dport, "proto": proto, **extra}
    raw = {"@timestamp": iso(t + timedelta(milliseconds=R.randint(50, 900))),
           "log": {"offset": OFFSET[0], "file": {"path": "C:\\Program Files\\Suricata\\log\\eve.json", "fingerprint": FINGERPRINT}},
           "input": {"type": "filestream"}, "agent": {"type": "filebeat", "version": "9.5.4"},
           "ecs": {"version": "8.0.0"}, "host": {"name": SENSOR}, **e}
    key = f"{SENSOR}|{FINGERPRINT}|{OFFSET[0]}|{fid}|{event_type}|{e['timestamp']}"
    OFFSET[0] += len(json.dumps(e, separators=(",", ":"))) + 2
    fl, app = e.get("flow", {}), e.get("app_proto")
    emit("network", key, t, raw, host=SENSOR, event_type=event_type, src_ip=src, src_port=sport, dst_ip=dst, dst_port=dport,
         protocol=(app if app and app != "failed" else proto).lower(),
         domain=(e.get("dns", {}).get("queries") or [{}])[0].get("rrname") or e.get("tls", {}).get("sni")
         or e.get("http", {}).get("hostname"),
         signature=e.get("anomaly", {}).get("event"),
         bytes_out=fl.get("bytes_toserver"), bytes_in=fl.get("bytes_toclient"),
         packets_out=fl.get("pkts_toserver"), packets_in=fl.get("pkts_toclient"))


def flow(t, secs, fid, src, sport, dst, dport, proto, app, up, down):
    end = t + timedelta(seconds=secs)
    eve(end + timedelta(seconds=R.uniform(30, 120)), fid, "flow", src, sport, dst, dport, proto, app_proto=app,
        flow={"pkts_toserver": up // 700 + R.randint(1, 4), "pkts_toclient": down // 1200 + R.randint(1, 4),
              "bytes_toserver": up, "bytes_toclient": down, "start": ist(t), "end": ist(end),
              "age": int(secs), "state": "closed" if proto == "TCP" else "established", "reason": "timeout", "alerted": False})


def new_conn():
    return R.randrange(10**14, 2**51), R.randint(49152, 65535)


def visit(t, host, site, prefix, kind):
    ip4, ip6 = host[2], host[3]
    v6 = ip6 and kind == "quic" and site.endswith(("google.com", "youtube.com", "gstatic.com")) and R.random() < 0.5
    src = ip6 if v6 else ip4
    dst = f"2404:6800:4009:8{R.choice('23')}{R.choice('0123456789abcdef')}::200e" if v6 else prefix + str(R.randint(1, 254))
    fid, port = new_conn()
    eve(t, fid, "dns", ip4, port, GW, 53, "UDP",
        dns={"version": 3, "type": "request", "tx_id": 0, "id": R.randrange(65536),
             "queries": [{"rrname": site, "rrtype": "AAAA" if v6 else "A"}]})
    flow(t, 0.03, fid, ip4, port, GW, 53, "UDP", "dns", R.randint(60, 90), R.randint(90, 300))
    t += timedelta(milliseconds=R.randint(20, 80))
    fid, port = new_conn()
    if kind == "ntp":
        return flow(t, 0.05, fid, ip4, 123, dst, 123, "UDP", "ntp", 90, 90)
    up, down, secs = int(R.lognormvariate(8.5, 1)), int(R.lognormvariate(11, 1.6)), R.lognormvariate(3, 1.5)
    if kind == "quic":
        eve(t, fid, "quic", src, port, dst, 443, "UDP", quic={"version": "1", "sni": site})
    elif kind == "tls":
        eve(t, fid, "tls", src, port, dst, 443, "TCP", tls={"subject": f"CN={site}", "sni": site, "version": "TLS 1.3"})
    else:
        url, agent = HTTP[site]
        down = R.randint(400, 9000)
        eve(t, fid, "http", src, port, dst, 80, "TCP", tx_id=0,
            http={"hostname": site, "url": url, "http_user_agent": agent, "http_method": "GET",
                  "protocol": "HTTP/1.1", "status": 200, "length": down - 300})
    flow(t, secs, fid, src, port, dst, 443 if kind != "http" else 80, "UDP" if kind == "quic" else "TCP",
         kind, up, down)


def network():
    for host in HOSTS:
        for h in hours():
            for t in times(h, round(10 * busy(h) * R.uniform(0.6, 1.4))):
                fid, port = new_conn()
                if R.random() < 0.06:  # mapped drive on the file server
                    flow(t, R.lognormvariate(4, 1.5), fid, host[2], port, FILESRV, 445, "TCP", "smb",
                         int(R.lognormvariate(9, 1.5)), int(R.lognormvariate(12, 2)))
                elif R.random() < 0.02:  # harmless protocol-detection noise Suricata logs on real traffic
                    eve(t, fid, "anomaly", host[2], port, R.choice(SITES)[2] + str(R.randint(1, 254)), 443, "TCP",
                        anomaly={"app_proto": "tls", "type": "applayer", "layer": "proto_detect",
                                 "event": R.choice(["APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION",
                                                    "APPLAYER_WRONG_DIRECTION_FIRST_DATA"])})
                else:
                    site, _, prefix, kind = R.choices(SITES, [s[1] for s in SITES])[0]
                    visit(t, host, site, prefix, kind)
            for t in times(h, R.randint(0, 2)):
                site, _, prefix, kind = R.choice(BACKGROUND)
                visit(t, host, site, prefix, kind)


# ---------------------------------------------------------------- honeypot (Cowrie)
HONEYPOT, HONEYPOT_IP = "demo-decoy", "192.168.10.50"
CLIENTS = ["SSH-2.0-Go", "SSH-2.0-libssh_0.9.6", "SSH-2.0-libssh2_1.10.0", "SSH-2.0-paramiko_3.4.0",
           "SSH-2.0-OpenSSH_8.9p1", "SSH-2.0-PuTTY_Release_0.81"]
USERS = ["root"] * 6 + ["admin", "ubuntu", "user", "test", "oracle", "postgres", "pi", "git", "guest", "support"]
LOGIN_SAMPLES = range(16)


def cowrie(t, sess, ip, eventid, message, **f):
    e = {"eventid": eventid, "src_ip": ip, **f, "session": sess, "message": message, "sensor": HONEYPOT,
         "timestamp": t.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")}
    emit("honeypot", f"{HONEYPOT}|{sess}|{eventid}|{e['timestamp']}|{message}", t, e, host=HONEYPOT,
         event_type="login" if eventid.startswith("cowrie.login.") else eventid[7:].replace(".", "_"),
         outcome={"cowrie.login.success": "success", "cowrie.login.failed": "failure"}.get(eventid),
         src_ip=ip, src_port=f.get("src_port"), dst_ip=f.get("dst_ip"), dst_port=f.get("dst_port"),
         protocol=f.get("protocol"), user=f.get("username"))


def honeypot():
    sources = [f"198.51.100.{index}" for index in range(101, 181)]
    weights = [1 / (i + 1) for i in range(len(sources))]  # a few sources keep coming back
    for h in hours():
        for t in times(h, R.randint(2, 10)):
            ip, sess, port = R.choices(sources, weights)[0], f"{R.getrandbits(48):012x}", R.randint(32768, 60999)
            telnet, start = R.random() < 0.15, t
            dport = 2223 if telnet else 2222
            cowrie(t, sess, ip, "cowrie.session.connect", f"New connection: {ip}:{port} ({HONEYPOT_IP}:{dport}) [session: {sess}]",
                   src_port=port, dst_ip=HONEYPOT_IP, dst_port=dport, protocol="telnet" if telnet else "ssh")
            if not telnet:
                t += timedelta(milliseconds=R.randint(80, 600))
                v = R.choice(CLIENTS)
                cowrie(t, sess, ip, "cowrie.client.version", f"Remote SSH version: {v}", version=v)
            for _ in range(R.choice([0, 1, 1, 2, 3, 5, 8])):
                t += timedelta(seconds=R.uniform(0.5, 4))
                user, sample = R.choice(USERS), R.choice(LOGIN_SAMPLES)
                ok = user == "root" and sample not in (0, 3)
                outcome = "success" if ok else "failed"
                cowrie(t, sess, ip, f"cowrie.login.{outcome}",
                       f"Synthetic login for {user}: {outcome}", username=user)
                if ok:
                    break
            t += timedelta(seconds=R.uniform(0.2, 30))
            d = (t - start).total_seconds()
            cowrie(t, sess, ip, "cowrie.session.closed", f"Connection lost after {d:.1f} seconds", duration=round(d, 1))


def generate() -> list[dict]:
    R.seed(2026)
    EVENTS.clear()
    RECORD.clear()
    endpoint()
    network()
    honeypot()
    return [event for _, event in sorted(EVENTS, key=lambda item: item[0])]
