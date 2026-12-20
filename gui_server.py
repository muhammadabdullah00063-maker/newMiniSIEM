#!/usr/bin/env python3
"""
Lightweight HTTP bridge & static server for the MiniSIEM C++ CLI (siem.exe).
Does not modify the C++ backend; communicates strictly via siem.exe stdin/stdout.
"""

import argparse
import http.server
import json
import os
import re
import socketserver
import subprocess
import sys
import threading
import urllib.parse
import webbrowser
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
SIEM_EXE = BASE_DIR / ("siem.exe" if os.name == "nt" else "siem")
FRONTEND_DIR = BASE_DIR / "frontend"
UPLOADS_DIR = BASE_DIR / "uploads"

# In-memory UI session state (tracks active file selections)
STATE_LOCK = threading.Lock()
APP_STATE = {
    "events_file": "events.csv" if (BASE_DIR / "events.csv").exists() else "",
    "rules_file": "rules.txt" if (BASE_DIR / "rules.txt").exists() else "",
}


def sanitize_token(value: str) -> str:
    """Ensure a string passed to `cin >>` has no whitespace or control characters."""
    cleaned = re.sub(r"\s+", "", value.strip())
    return cleaned


def safe_rel_path(rel_path: str) -> Path | None:
    """Resolve a relative path safely inside BASE_DIR."""
    if not rel_path:
        return None
    candidate = (BASE_DIR / rel_path).resolve()
    try:
        candidate.relative_to(BASE_DIR)
    except ValueError:
        return None
    return candidate


def list_workspace_files() -> dict:
    """List available CSV event files and TXT rule files in BASE_DIR and uploads/."""
    event_files = []
    rule_files = []

    search_roots = [BASE_DIR]
    if UPLOADS_DIR.exists():
        search_roots.append(UPLOADS_DIR)

    for root in search_roots:
        for item in sorted(root.iterdir()):
            if not item.is_file():
                continue
            rel = item.relative_to(BASE_DIR).as_posix()
            # Ignore whitespace in filenames since C++ `cin >> filename` cannot read spaces
            if " " in rel:
                continue
            low = item.name.lower()
            if low.endswith(".csv"):
                event_files.append(rel)
            elif low.endswith(".txt") and low not in {"blocklist.txt", "incident_report.txt"}:
                rule_files.append(rel)

    return {"event_files": event_files, "rule_files": rule_files}


def run_siem_sequence(commands: list[str]) -> tuple[str, list[str]]:
    """
    Execute siem.exe with a sequence of stdin tokens/lines ending with '9' (Exit).
    Returns (full_stdout, segments_per_prompt).
    """
    if not SIEM_EXE.exists():
        raise FileNotFoundError(f"C++ binary not found: {SIEM_EXE}")

    stdin_payload = "\n".join(commands + ["9", ""])
    proc = subprocess.run(
        [str(SIEM_EXE)],
        cwd=str(BASE_DIR),
        input=stdin_payload,
        text=True,
        capture_output=True,
        timeout=15,
    )
    stdout = proc.stdout.replace("\r\n", "\n")
    if proc.returncode != 0 and not stdout:
        raise RuntimeError(proc.stderr or f"siem.exe exited with code {proc.returncode}")

    # Split output right after each "Enter choice (1-9): " or "Enter choice (1-10): " prompt
    parts = re.split(r"Enter choice \(1-(?:9|10)\): ", stdout)
    # parts[0] is initial banner; parts[1..] are responses to each command
    segments = []
    for part in parts[1:]:
        # Strip trailing menu banner from each segment
        menu_idx = part.find("\n=== MINI SIEM:")
        if menu_idx != -1:
            part = part[:menu_idx]
        segments.append(part.strip())
    return stdout, segments


def parse_load_events_output(text: str) -> dict:
    info = {
        "ok": False,
        "loaded": 0,
        "skipped": 0,
        "skipped_lines": [],
        "message": text,
    }
    clean = text.replace("Enter events file name: ", "").strip()
    info["message"] = clean
    if clean.startswith("Could not open file:"):
        return info
    m = re.search(r"Loaded\s+(\d+)\s+events\s+\((\d+)\s+skipped\)(?:\s+at line\(s\):\s*(.+))?", clean)
    if m:
        info["ok"] = True
        info["loaded"] = int(m.group(1))
        info["skipped"] = int(m.group(2))
        if m.group(3):
            info["skipped_lines"] = [int(x.strip()) for x in m.group(3).split(",") if x.strip().isdigit()]
    return info


def parse_load_rules_output(text: str) -> dict:
    info = {
        "ok": False,
        "loaded": 0,
        "rejected": 0,
        "warnings": [],
        "message": text,
    }
    clean = text.replace("Enter rules file name: ", "").strip()
    info["message"] = clean
    if clean.startswith("Could not open file:"):
        return info
    for line in clean.splitlines():
        if line.startswith("Rejected rule at line"):
            info["warnings"].append(line)
        m = re.search(r"Loaded\s+(\d+)\s+rules\s+\((\d+)\s+rejected\)\.", line)
        if m:
            info["ok"] = True
            info["loaded"] = int(m.group(1))
            info["rejected"] = int(m.group(2))
    return info


def parse_detection_output(text: str) -> dict:
    m = re.search(r"Detection complete\.\s+(\d+)\s+alert\(s\) raised\.", text)
    if m:
        return {"ok": True, "alert_count": int(m.group(1)), "message": text.strip()}
    return {"ok": False, "alert_count": 0, "message": text.strip()}


def parse_alerts_output(text: str) -> list[dict]:
    alerts = []
    lines = [ln.rstrip() for ln in text.splitlines() if ln.strip()]
    i = 0
    while i < len(lines):
        line = lines[i]
        m = re.match(r"^\[(\w+)\]\s+(\d{2}:\d{2}:\d{2})\s+(\S+)\s+(\S+)\s+(.+)$", line)
        if m:
            reason = ""
            if i + 1 < len(lines) and lines[i + 1].strip().startswith("reason:"):
                reason = lines[i + 1].strip()[len("reason:"):].strip()
                i += 1
            alerts.append({
                "severity": m.group(1),
                "time": m.group(2),
                "rule": m.group(3),
                "ip": m.group(4),
                "user": m.group(5),
                "reason": reason,
            })
        i += 1
    return alerts


def parse_risk_output(text: str) -> dict:
    rows = []
    blocklist_msg = ""
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("IP "):
            continue
        if stripped.startswith("Saved blocklist.txt") or stripped.startswith("WARNING:"):
            blocklist_msg = stripped
            continue
        m = re.match(r"^(\S+)\s+(\d+)\s+(\d+)\s+(BLOCKED|monitored)$", stripped)
        if m:
            rows.append({
                "ip": m.group(1),
                "alerts": int(m.group(2)),
                "score": int(m.group(3)),
                "status": m.group(4),
                "blocked": m.group(4) == "BLOCKED",
            })
    return {"rows": rows, "message": blocklist_msg}


def parse_heatmap_output(text: str) -> dict:
    buckets = ["00-03", "04-07", "08-11", "12-15", "16-19", "20-23"]
    rows = []
    for line in text.splitlines():
        parts = line.split()
        if not parts:
            continue
        if parts[0] in {"LOGIN_FAIL", "LOGIN_OK", "CONN", "PRIV_ESC"} and len(parts) >= 7:
            rows.append({
                "type": parts[0],
                "counts": [int(x) for x in parts[1:7]],
            })
    return {"buckets": buckets, "rows": rows}


def parse_search_output(text: str) -> dict:
    clean = text.replace("Enter IP or user to search: ", "").strip()
    matches = []
    summary = ""
    for line in clean.splitlines():
        if line.endswith("event(s) found."):
            summary = line
            continue
        parts = line.split(",")
        if len(parts) == 5:
            matches.append({
                "time": parts[0],
                "ip": parts[1],
                "user": parts[2],
                "type": parts[3],
                "detail": parts[4],
            })
    return {"matches": matches, "summary": summary}


def read_events_preview(events_rel: str) -> list[dict]:
    """Read raw CSV rows for table display alongside C++ validation state."""
    path = safe_rel_path(events_rel)
    if not path or not path.exists():
        return []
    valid_types = {"LOGIN_FAIL", "LOGIN_OK", "CONN", "PRIV_ESC"}
    rows = []
    with path.open("r", encoding="utf-8", errors="replace") as f:
        for idx, raw in enumerate(f, start=1):
            line = raw.strip()
            if not line:
                continue
            parts = line.split(",")
            is_valid = (
                len(parts) == 5
                and bool(re.match(r"^(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d$", parts[0]))
                and bool(parts[1])
                and parts[3] in valid_types
            )
            if is_valid:
                rows.append({
                    "line": idx,
                    "time": parts[0],
                    "ip": parts[1],
                    "user": parts[2],
                    "type": parts[3],
                    "detail": parts[4],
                    "valid": True,
                })
            else:
                rows.append({
                    "line": idx,
                    "raw": line,
                    "time": parts[0] if len(parts) > 0 else "",
                    "ip": parts[1] if len(parts) > 1 else "",
                    "user": parts[2] if len(parts) > 2 else "",
                    "type": parts[3] if len(parts) > 3 else "INVALID",
                    "detail": parts[4] if len(parts) > 4 else "",
                    "valid": False,
                })
    return rows


def read_rules_preview(rules_rel: str) -> list[dict]:
    path = safe_rel_path(rules_rel)
    if not path or not path.exists():
        return []
    valid_names = {"BRUTE_FORCE", "TAKEOVER", "PORT_SCAN", "OFF_HOURS"}
    valid_sevs = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
    rules = []
    with path.open("r", encoding="utf-8", errors="replace") as f:
        for idx, raw in enumerate(f, start=1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            valid = (
                len(parts) == 4
                and parts[0] in valid_names
                and parts[1].isdigit()
                and parts[2].isdigit()
                and parts[3] in valid_sevs
            )
            if valid:
                p1_val, p2_val = int(parts[1]), int(parts[2])
                if parts[0] == "OFF_HOURS":
                    valid = (0 <= p1_val <= 23) and (0 <= p2_val <= 24) and (p1_val != p2_val)
                else:
                    valid = (p1_val >= 1) and (p2_val >= 0)
            rules.append({
                "line": idx,
                "name": parts[0] if len(parts) > 0 else "",
                "p1": int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0,
                "p2": int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else 0,
                "severity": parts[3] if len(parts) > 3 else "",
                "raw": line,
                "valid": valid,
            })
    return rules


def build_full_state(export_report: bool = True, search_query: str = "") -> dict:
    with STATE_LOCK:
        events_file = APP_STATE["events_file"]
        rules_file = APP_STATE["rules_file"]

    files = list_workspace_files()
    result = {
        "events_file": events_file,
        "rules_file": rules_file,
        "files": files,
        "events": read_events_preview(events_file) if events_file else [],
        "rules": read_rules_preview(rules_file) if rules_file else [],
        "load_events": None,
        "load_rules": None,
        "detection": None,
        "alerts": [],
        "search": None,
        "risk": {"rows": [], "message": ""},
        "heatmap": {"buckets": ["00-03", "04-07", "08-11", "12-15", "16-19", "20-23"], "rows": []},
        "blocklist": [],
        "report_text": "",
        "cli_output": "",
        "cli_search_query": "",
    }

    cmds = []
    cmd_tags = []
    has_events = bool(events_file and safe_rel_path(events_file) and safe_rel_path(events_file).exists())
    has_rules = bool(rules_file and safe_rel_path(rules_file) and safe_rel_path(rules_file).exists())

    # Pick a meaningful default IP for Option 5 (Search events)
    chosen_query = sanitize_token(search_query)
    if not chosen_query and result["events"]:
        valid_ips = [e["ip"] for e in result["events"] if e.get("valid") and e.get("ip")]
        if "203.0.113.7" in valid_ips:
            chosen_query = "203.0.113.7"
        elif valid_ips:
            chosen_query = valid_ips[0]
    if not chosen_query:
        chosen_query = "203.0.113.7"
    result["cli_search_query"] = chosen_query

    if has_events:
        cmds.extend(["1", events_file])
        cmd_tags.append("load_events")
    if has_rules:
        cmds.extend(["2", rules_file])
        cmd_tags.append("load_rules")

    if has_events and has_rules:
        cmds.extend(["3", "4", "5", chosen_query, "6", "7"])
        cmd_tags.extend(["detection", "alerts", "search", "risk", "heatmap"])
        if export_report:
            cmds.append("8")
            cmd_tags.append("export")
    elif has_events:
        cmds.extend(["5", chosen_query, "7"])
        cmd_tags.extend(["search", "heatmap"])

    if cmds:
        raw_stdout, segments = run_siem_sequence(cmds)
        result["cli_output"] = raw_stdout
        for tag, seg in zip(cmd_tags, segments):
            if tag == "load_events":
                result["load_events"] = parse_load_events_output(seg)
            elif tag == "load_rules":
                result["load_rules"] = parse_load_rules_output(seg)
            elif tag == "detection":
                result["detection"] = parse_detection_output(seg)
            elif tag == "alerts":
                result["alerts"] = parse_alerts_output(seg)
            elif tag == "search":
                result["search"] = parse_search_output(seg)
            elif tag == "risk":
                result["risk"] = parse_risk_output(seg)
            elif tag == "heatmap":
                result["heatmap"] = parse_heatmap_output(seg)
            elif tag == "export":
                result["export_message"] = seg

    bl_path = BASE_DIR / "blocklist.txt"
    if bl_path.exists():
        result["blocklist"] = [ln.strip() for ln in bl_path.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]

    rep_path = BASE_DIR / "incident_report.txt"
    if rep_path.exists():
        result["report_text"] = rep_path.read_text(encoding="utf-8", errors="replace")

    return result


class MiniSiemHandler(http.server.BaseHTTPRequestHandler):
    server_version = "MiniSIEM-UI/1.0"

    def log_message(self, format, *args):
        # Keep console output tidy
        pass

    def _send_json(self, payload: dict, status: int = 200):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        if length > 10 * 1024 * 1024:
            raise ValueError("Payload too large (max 10 MB)")
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8"))

    def _serve_static(self, req_path: str):
        rel = "index.html" if req_path in ("/", "") else req_path.lstrip("/")
        target = (FRONTEND_DIR / rel).resolve()
        try:
            target.relative_to(FRONTEND_DIR.resolve())
        except ValueError:
            self.send_error(403)
            return

        if not target.is_file():
            self.send_error(404)
            return

        mime = "text/html; charset=utf-8"
        if target.suffix == ".css":
            mime = "text/css; charset=utf-8"
        elif target.suffix == ".js":
            mime = "application/javascript; charset=utf-8"
        elif target.suffix == ".svg":
            mime = "image/svg+xml"
        elif target.suffix == ".json":
            mime = "application/json; charset=utf-8"

        data = target.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/api/state":
            try:
                self._send_json(build_full_state(export_report=True))
            except Exception as exc:
                self._send_json({"error": str(exc)}, status=500)
            return

        if path == "/api/report/download":
            rep_path = BASE_DIR / "incident_report.txt"
            if not rep_path.exists():
                self.send_error(404, "No incident_report.txt generated yet.")
                return
            data = rep_path.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="incident_report.txt"')
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        self._serve_static(path)

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        try:
            body = self._read_json_body()
        except Exception as exc:
            self._send_json({"error": f"Invalid JSON: {exc}"}, status=400)
            return

        try:
            if path == "/api/select":
                events_file = sanitize_token(body.get("events_file", ""))
                rules_file = sanitize_token(body.get("rules_file", ""))
                with STATE_LOCK:
                    if events_file:
                        p = safe_rel_path(events_file)
                        if not p or not p.exists():
                            self._send_json({"error": f"Events file not found: {events_file}"}, status=404)
                            return
                        APP_STATE["events_file"] = events_file
                    if rules_file:
                        p = safe_rel_path(rules_file)
                        if not p or not p.exists():
                            self._send_json({"error": f"Rules file not found: {rules_file}"}, status=404)
                            return
                        APP_STATE["rules_file"] = rules_file
                self._send_json(build_full_state())
                return

            if path == "/api/run":
                q = sanitize_token(body.get("search_query", ""))
                self._send_json(build_full_state(export_report=True, search_query=q))
                return

            if path == "/api/export":
                q = sanitize_token(body.get("search_query", ""))
                self._send_json(build_full_state(export_report=True, search_query=q))
                return

            if path == "/api/search":
                key = sanitize_token(body.get("query", ""))
                with STATE_LOCK:
                    events_file = APP_STATE["events_file"]
                if not events_file:
                    self._send_json({"error": "No events file loaded."}, status=400)
                    return
                if not key:
                    self._send_json({"matches": [], "summary": "Enter an IP or username to search."})
                    return
                raw_stdout, segments = run_siem_sequence(["1", events_file, "5", key])
                parsed_search = parse_search_output(segments[1] if len(segments) > 1 else "")
                parsed_search["cli_output"] = raw_stdout
                self._send_json(parsed_search)
                return

            if path == "/api/upload":
                kind = body.get("kind", "")
                filename = body.get("filename", "")
                content = body.get("content", "")
                if kind not in {"events", "rules"}:
                    self._send_json({"error": "Invalid upload kind."}, status=400)
                    return
                base = re.sub(r"[^A-Za-z0-9._-]", "_", Path(filename or "upload.txt").name)
                if not base:
                    base = "events_upload.csv" if kind == "events" else "rules_upload.txt"
                UPLOADS_DIR.mkdir(parents=True, exist_ok=True)
                target = (UPLOADS_DIR / base).resolve()
                target.relative_to(UPLOADS_DIR.resolve())
                # Normalize line endings to \n for clean C++ getline parsing
                normalized = content.replace("\r\n", "\n").replace("\r", "\n")
                target.write_text(normalized, encoding="utf-8", newline="\n")
                rel = target.relative_to(BASE_DIR).as_posix()
                with STATE_LOCK:
                    if kind == "events":
                        APP_STATE["events_file"] = rel
                    else:
                        APP_STATE["rules_file"] = rel
                self._send_json(build_full_state())
                return

            if path == "/api/rules/save":
                rules = body.get("rules", [])
                target_rel = sanitize_token(body.get("rules_file", "")) or APP_STATE["rules_file"] or "rules.txt"
                target = safe_rel_path(target_rel)
                if not target or target.suffix.lower() != ".txt":
                    self._send_json({"error": "Invalid target rules file."}, status=400)
                    return
                lines = []
                for r in rules:
                    name = sanitize_token(str(r.get("name", "")))
                    p1 = sanitize_token(str(r.get("p1", "")))
                    p2 = sanitize_token(str(r.get("p2", "")))
                    sev = sanitize_token(str(r.get("severity", "")))
                    if name and p1 and p2 and sev:
                        lines.append(f"{name} {p1} {p2} {sev}")
                target.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8", newline="\n")
                with STATE_LOCK:
                    APP_STATE["rules_file"] = target.relative_to(BASE_DIR).as_posix()
                self._send_json(build_full_state())
                return

            if path == "/api/events/add":
                event = body.get("event", {})
                time_str = sanitize_token(str(event.get("time", "")))
                ip = sanitize_token(str(event.get("ip", "")))
                user = sanitize_token(str(event.get("user", ""))) or "-"
                ev_type = sanitize_token(str(event.get("type", "")))
                detail = sanitize_token(str(event.get("detail", ""))) or "0"
                if not time_str or not ip or not ev_type:
                    self._send_json({"error": "Time, IP, and Event Type are required."}, status=400)
                    return
                with STATE_LOCK:
                    events_rel = APP_STATE["events_file"] or "events.csv"
                target = safe_rel_path(events_rel)
                if not target:
                    self._send_json({"error": "Invalid events file."}, status=400)
                    return
                existing = target.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n") if target.exists() else ""
                if existing and not existing.endswith("\n"):
                    existing += "\n"
                new_line = f"{time_str},{ip},{user},{ev_type},{detail}\n"
                target.write_text(existing + new_line, encoding="utf-8", newline="\n")
                self._send_json(build_full_state())
                return

            self._send_json({"error": "Unknown API endpoint."}, status=404)
        except Exception as exc:
            self._send_json({"error": str(exc)}, status=500)


class ReusableTCPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main():
    parser = argparse.ArgumentParser(description="MiniSIEM Web Frontend Server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--no-browser", action="store_true", help="Do not open browser automatically")
    parser.add_argument("--live", action="store_true", help="Live mode: watch live_events.csv and auto-refresh")
    args = parser.parse_args()

    if args.live:
        (BASE_DIR / "live_events.csv").touch(exist_ok=True)
        with STATE_LOCK:
            APP_STATE["events_file"] = "live_events.csv"

    if not SIEM_EXE.exists():
        print(f"Error: {SIEM_EXE} not found. Please build main.cpp first.", file=sys.stderr)
        sys.exit(1)

    server = ReusableTCPServer((args.host, args.port), MiniSiemHandler)
    actual_port = server.server_address[1]
    url = f"http://{args.host}:{actual_port}/"
    print(f"MiniSIEM GUI running at {url}")
    print(f"Using untouched C++ backend: {SIEM_EXE}")
    print("Press Ctrl+C to stop.")

    if not args.no_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url + ("?live=1" if args.live else ""))).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down MiniSIEM GUI...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
