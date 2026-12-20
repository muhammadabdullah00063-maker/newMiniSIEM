#!/usr/bin/env python3
"""MiniSIEM collector for Windows.  Run from an ADMINISTRATOR terminal.

Local mode (writes live_events.csv on this machine):
    python collector.py [--firewall]

Agent mode (sends events to a receiver.py running on the SIEM machine):
    python collector.py --server http://10.255.247.10:8765 --token MYSECRET [--name LAPTOP2]

Output lines match events.csv:  HH:MM:SS,ip,user,TYPE,detail
Uses only the Python standard library + built-in wevtutil.
"""
import argparse, os, re, socket, subprocess, sys, time, uuid
import urllib.error, urllib.parse, urllib.request
import xml.etree.ElementTree as ET
from collections import deque
from datetime import datetime, timedelta, timezone

FW_LOG = r"C:\Windows\System32\LogFiles\Firewall\pfirewall.log"
EVT = {"4625": "LOGIN_FAIL", "4624": "LOGIN_OK", "4672": "PRIV_ESC"}
# Interactive (2), Network (3, remote only), Unlock (7), RDP (10), CachedInteractive (11)
LOGON_TYPES_OK = {"2", "3", "7", "10", "11"}
LOCAL = {"", "-", "::1", "127.0.0.1", "::ffff:127.0.0.1"}
IGNORE_USERS = {"", "SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON"}
ZERO_LOGON_IDS = {"", "-", "0x0", "0x00000000", "0x0000000000000000"}
TYPE_ORDER = {"LOGIN_FAIL": 0, "LOGIN_OK": 1, "CONN": 2, "PRIV_ESC": 3}


def _norm_logon_id(val):
    if not val:
        return ""
    s = val.strip().lower()
    return "" if s in ZERO_LOGON_IDS else s


def _clean_user(user):
    cleaned = re.sub(r"\s+", "_", (user or "").strip()).replace(",", "_")
    return cleaned


def _clean_port(port):
    p = (port or "").strip()
    return p if p.isdigit() and int(p) > 0 else "0"


class BoundedSet:
    """Insertion-ordered set capped at maxsize so old entries age out without full wipe."""
    def __init__(self, maxsize=20000):
        self.maxsize = maxsize
        self._set = set()
        self._q = deque()

    def add(self, item):
        if item in self._set:
            return
        if len(self._q) >= self.maxsize:
            oldest = self._q.popleft()
            self._set.discard(oldest)
        self._set.add(item)
        self._q.append(item)

    def __contains__(self, item):
        return item in self._set


class CollectorState:
    """Stateful parser & deduplicator for Windows Security events."""
    def __init__(self, login_dedup_sec=3.0, priv_dedup_sec=5.0):
        self.seen_rids = BoundedSet(20000)
        self.accepted_logon_ids = BoundedSet(10000)
        self.accepted_logon_ips = {}  # logon_id -> ip (bounded alongside accepted_logon_ids)
        self.ignored_logon_ids = BoundedSet(10000)
        self.seen_priv_logon_ids = BoundedSet(10000)
        self.recent_login_ok = {}   # (user, ip) -> utc_epoch
        self.recent_priv_esc = {}   # (user, ip) -> utc_epoch
        self.login_dedup_sec = login_dedup_sec
        self.priv_dedup_sec = priv_dedup_sec
        self.last_rid = 0

    def _prune_recent(self, now_ts):
        for cache, ttl in ((self.recent_login_ok, 60.0), (self.recent_priv_esc, 60.0)):
            if len(cache) > 512:
                stale = [k for k, ts in cache.items() if now_ts - ts > ttl]
                for k in stale:
                    del cache[k]

    def process_xml_events(self, root):
        """Parse XML <r>...</r> root and return sorted list of (dt, rid_int, row_tuple)."""
        raw_items = []
        for ev in root:
            s = ev.find("System")
            if s is None:
                continue
            rid_txt = s.findtext("EventRecordID")
            eid = s.findtext("EventID")
            if not rid_txt or eid not in EVT:
                continue
            try:
                rid_int = int(rid_txt)
            except ValueError:
                continue
            if rid_int > self.last_rid:
                self.last_rid = rid_int
            if rid_int in self.seen_rids:
                continue
            self.seen_rids.add(rid_int)

            tc = s.find("TimeCreated")
            sys_time = tc.get("SystemTime", "") if tc is not None else ""
            m = re.match(r"(\d+-\d+-\d+T\d+:\d+:\d+)(?:\.(\d+))?", sys_time)
            if not m:
                continue
            frac = (m.group(2) or "")[:6].ljust(6, "0")
            dt = datetime.strptime(f"{m.group(1)}.{frac}", "%Y-%m-%dT%H:%M:%S.%f").replace(tzinfo=timezone.utc)
            d = {x.get("Name"): (x.text or "") for x in ev.iter("Data")}
            raw_items.append((dt, rid_int, eid, d))

        if not raw_items:
            return []

        # Process all 4624/4625 events before any 4672 in the batch so ignored/accepted LogonIds are populated first
        raw_items.sort(key=lambda item: (0 if item[2] != "4672" else 1, item[0], item[1]))

        accepted = []
        for dt, rid_int, eid, d in raw_items:
            ts = dt.timestamp()
            self._prune_recent(ts)

            if eid == "4624":
                user = _clean_user(d.get("TargetUserName", ""))
                lid = _norm_logon_id(d.get("TargetLogonId"))
                linked_id = _norm_logon_id(d.get("TargetLinkedLogonId"))
                logon_type = d.get("LogonType", "").strip()
                raw_ip = d.get("IpAddress", "-").strip()

                # Filter machine/system/empty accounts and unsupported logon types
                if (not user or user == "-" or user.endswith("$")
                        or user.upper() in IGNORE_USERS
                        or user.upper().startswith(("DWM-", "UMFD-"))):
                    if lid:
                        self.ignored_logon_ids.add(lid)
                    continue

                if logon_type not in LOGON_TYPES_OK:
                    if lid:
                        self.ignored_logon_ids.add(lid)
                    continue

                # LogonType 3 (Network) with local/empty IP is internal RPC/SMB noise, not a login
                if logon_type == "3" and raw_ip in LOCAL:
                    if lid:
                        self.ignored_logon_ids.add(lid)
                    continue

                ip = "127.0.0.1" if raw_ip in LOCAL else raw_ip

                # Deduplicate UAC split-token pairs (filtered + elevated 4624 share TargetLinkedLogonId)
                if (lid and lid in self.accepted_logon_ids) or (linked_id and linked_id in self.accepted_logon_ids):
                    if lid:
                        self.accepted_logon_ids.add(lid)
                        self.accepted_logon_ips[lid] = ip
                    if linked_id:
                        self.accepted_logon_ids.add(linked_id)
                        self.accepted_logon_ips[linked_id] = ip
                    continue

                # Fallback dedup for multi-logon Windows sign-in (e.g. Interactive + CachedInteractive)
                prev_ts = self.recent_login_ok.get((user, ip))
                if prev_ts is not None and abs(ts - prev_ts) <= self.login_dedup_sec:
                    if lid:
                        self.accepted_logon_ids.add(lid)
                        self.accepted_logon_ips[lid] = ip
                    if linked_id:
                        self.accepted_logon_ids.add(linked_id)
                        self.accepted_logon_ips[linked_id] = ip
                    continue

                if lid:
                    self.accepted_logon_ids.add(lid)
                    self.accepted_logon_ips[lid] = ip
                if linked_id:
                    self.accepted_logon_ids.add(linked_id)
                    self.accepted_logon_ips[linked_id] = ip
                if len(self.accepted_logon_ips) > 10000:
                    self.accepted_logon_ips = {k: v for k, v in self.accepted_logon_ips.items() if k in self.accepted_logon_ids}
                self.recent_login_ok[(user, ip)] = ts
                port = _clean_port(d.get("IpPort"))
                accepted.append((dt, rid_int, (dt.astimezone().strftime("%H:%M:%S"), ip, user, "LOGIN_OK", port)))

            elif eid == "4625":
                user = _clean_user(d.get("TargetUserName", ""))
                if (user.endswith("$") or user.upper() in IGNORE_USERS
                        or user.upper().startswith(("DWM-", "UMFD-"))):
                    continue
                if not user:
                    user = "-"
                raw_ip = d.get("IpAddress", "-").strip()
                ip = "127.0.0.1" if raw_ip in LOCAL else raw_ip
                port = _clean_port(d.get("IpPort"))
                accepted.append((dt, rid_int, (dt.astimezone().strftime("%H:%M:%S"), ip, user, "LOGIN_FAIL", port)))

            elif eid == "4672":
                user = _clean_user(d.get("SubjectUserName", ""))
                if (not user or user == "-" or user.endswith("$")
                        or user.upper() in IGNORE_USERS
                        or user.upper().startswith(("DWM-", "UMFD-"))):
                    continue
                slid = _norm_logon_id(d.get("SubjectLogonId"))
                if slid and (slid in self.ignored_logon_ids or slid in self.seen_priv_logon_ids):
                    continue
                if slid:
                    self.seen_priv_logon_ids.add(slid)

                ip = self.accepted_logon_ips.get(slid, "127.0.0.1") if slid else "127.0.0.1"
                prev_priv = self.recent_priv_esc.get((user, ip))
                if prev_priv is not None and abs(ts - prev_priv) <= self.priv_dedup_sec:
                    continue
                self.recent_priv_esc[(user, ip)] = ts
                accepted.append((dt, rid_int, (dt.astimezone().strftime("%H:%M:%S"), ip, user, "PRIV_ESC", "0")))

        accepted.sort(key=lambda item: (item[0].replace(microsecond=0), TYPE_ORDER.get(item[2][3], 9), item[1]))
        return accepted


def _run_wevtutil(q, extra_args=None):
    cmd = ["wevtutil", "qe", "Security", f"/q:{q}", "/f:xml"] + (extra_args or ["/rd:false"])
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if r.returncode != 0:
        sys.exit("wevtutil failed - run this in an Administrator terminal.\n" + r.stderr.strip())
    xml = re.sub(r"""\sxmlns=("[^"]*"|'[^']*')""", "", r.stdout)
    return ET.fromstring("<r>" + xml + "</r>")


def query_latest_rid():
    """Return the latest EventRecordID in Security log (0 if empty)."""
    root = _run_wevtutil("*", ["/c:1", "/rd:true"])
    for ev in root:
        s = ev.find("System")
        if s is not None:
            rid_txt = s.findtext("EventRecordID")
            if rid_txt and rid_txt.isdigit():
                return int(rid_txt)
    return 0


def query_since_time(since):
    ts = since.strftime("%Y-%m-%dT%H:%M:%S.000Z")
    q = ("*[System[(EventID=4624 or EventID=4625 or EventID=4672) and "
         f"TimeCreated[@SystemTime>='{ts}']]]")
    return _run_wevtutil(q)


def query_since_rid(last_rid):
    q = ("*[System[(EventID=4624 or EventID=4625 or EventID=4672) and "
         f"EventRecordID>{last_rid}]]")
    return _run_wevtutil(q)


class Firewall:
    """Tails pfirewall.log. Enable with:
       netsh advfirewall set allprofiles logging droppedconnections enable"""
    def __init__(self):
        self.pos = os.path.getsize(FW_LOG) if os.path.exists(FW_LOG) else 0

    def read(self):
        rows = []
        try:
            with open(FW_LOG, "rb") as f:
                if os.path.getsize(FW_LOG) < self.pos:
                    self.pos = 0
                f.seek(self.pos)
                chunk = f.read()
        except OSError:
            return rows
        end = chunk.rfind(b"\n")
        if end < 0:
            return rows
        self.pos += end + 1
        for line in chunk[:end].decode(errors="replace").splitlines():
            p = line.split()
            if (len(p) >= 17 and p[2] == "DROP" and p[3] in ("TCP", "UDP")
                    and p[-1] == "RECEIVE" and p[4] not in LOCAL):
                rows.append((p[1], p[4], "-", "CONN", p[7]))
        return rows


def my_ip(server_url=None):
    """This machine's LAN IP toward the SIEM server (no packet is actually sent)."""
    target = ("10.255.255.255", 1)
    if server_url:
        try:
            parsed = urllib.parse.urlparse(server_url)
            if parsed.hostname:
                target = (parsed.hostname, parsed.port or 80)
        except ValueError:
            pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(target)
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return socket.gethostname()


def send(server, token, lines, batch_id=None):
    headers = {"X-Token": token, "Content-Type": "text/plain"}
    if batch_id:
        headers["X-Batch-Id"] = batch_id
    req = urllib.request.Request(server.rstrip("/") + "/ingest", data="\n".join(lines).encode(),
                                 headers=headers)
    with urllib.request.urlopen(req, timeout=10) as r:
        return r.status == 200


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="live_events.csv", help="local mode: output file")
    ap.add_argument("--server", help="agent mode: receiver URL, e.g. http://192.168.1.10:8765")
    ap.add_argument("--token", default="", help="agent mode: shared secret")
    ap.add_argument("--name", default=socket.gethostname().replace(",", "_"), help="this machine's name")
    ap.add_argument("--backfill", type=int, default=None, help="minutes of history at start "
                    "(default 30 locally, 0 in agent mode)")
    ap.add_argument("--interval", type=float, default=2.0)
    ap.add_argument("--firewall", action="store_true")
    a = ap.parse_args()
    if a.backfill is None:
        a.backfill = 0 if a.server else 30

    state = CollectorState()
    fw = Firewall() if a.firewall else None
    pending, pending_batch_id = [], None
    me = my_ip(a.server)
    host_tag = _clean_user(a.name)

    if a.backfill > 0:
        since = datetime.now(timezone.utc) - timedelta(minutes=a.backfill)
        initial_root = query_since_time(since)
        initial_items = state.process_xml_events(initial_root)
        # Ensure last_rid advances past any non-matching events too
        state.last_rid = max(state.last_rid, query_latest_rid())
    else:
        state.last_rid = query_latest_rid()
        initial_items = []

    if a.server:
        print(f"Agent '{host_tag}' ({me}) sending events to {a.server} (Ctrl+C to stop)")
    else:
        print(f"Collecting Windows Security events -> {a.out} (Ctrl+C to stop)")
    out = None if a.server else open(a.out, "a", encoding="utf-8", newline="")

    first_loop = True
    while True:
        if first_loop:
            items = initial_items
            first_loop = False
        else:
            latest = query_latest_rid()
            if latest < state.last_rid:
                # Windows Security event log was cleared/rotated
                state.last_rid = 0
            items = state.process_xml_events(query_since_rid(state.last_rid)) if latest > state.last_rid else []
            state.last_rid = max(state.last_rid, latest)

        rows = [row for _, _, row in items]
        if fw:
            fw_rows = fw.read()
            if fw_rows:
                rows.extend(fw_rows)
                rows.sort(key=lambda r: r[0])

        lines = []
        for t, ip, user, typ, detail in rows:
            if a.server:   # make events from different machines distinguishable
                ip = me if ip == "127.0.0.1" else ip
                user = f"{user}@{host_tag}"
            lines.append(",".join((t, ip, user, typ, detail)))

        if a.server:
            if lines:
                pending = (pending + lines)[-5000:]
                pending_batch_id = uuid.uuid4().hex
            if pending:
                if not pending_batch_id:
                    pending_batch_id = uuid.uuid4().hex
                try:
                    if send(a.server, a.token, pending, batch_id=pending_batch_id):
                        for l in pending:
                            print("sent:", l)
                        pending = []
                        pending_batch_id = None
                except (urllib.error.URLError, OSError) as e:
                    print(f"server unreachable ({e}); will retry, {len(pending)} event(s) queued")
        else:
            for l in lines:
                out.write(l + "\n")
                print(l)
            if lines:
                out.flush()
        time.sleep(a.interval)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
