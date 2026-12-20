#!/usr/bin/env python3
"""MiniSIEM receiver - run this on the machine that runs minisiem.

    python receiver.py --token MYSECRET            # listens on port 8765
    python receiver.py --token MYSECRET --port 9000 --out live_events.csv

Agents (collector.py --server ...) POST CSV lines here. Every line is validated,
then appended to live_events.csv, which minisiem live mode (option 10) is watching.
"""
import argparse, hmac, re, threading, time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TYPES = {"LOGIN_FAIL", "LOGIN_OK", "CONN", "PRIV_ESC"}
TIME = re.compile(r"^([01]\d|2[0-3]):[0-5]\d:[0-5]\d$")
IP = re.compile(r"^[0-9A-Za-z.:\-]{1,64}$")
lock = threading.Lock()
recent_batches = {}
recent_batch_order = deque()


def valid(line):
    f = line.split(",")
    return (len(line) < 300 and line.isprintable() and len(f) == 5 and TIME.match(f[0])
            and IP.match(f[1]) and f[2] and f[3] in TYPES and f[4])


def clean(line):
    """Spaces in a username or detail would break C++ cin >> / GUI parsers, so use underscores."""
    f = [x.strip() for x in line.strip().split(",")]
    if len(f) == 5:
        f[2] = re.sub(r"\s+", "_", f[2])
        f[4] = re.sub(r"\s+", "_", f[4]) or "0"
    return ",".join(f)


def _is_duplicate_batch(batch_id):
    if not batch_id:
        return False
    now = time.monotonic()
    with lock:
        while recent_batch_order and now - recent_batches.get(recent_batch_order[0], 0) > 120.0:
            old = recent_batch_order.popleft()
            recent_batches.pop(old, None)
        if batch_id in recent_batches:
            return True
        recent_batches[batch_id] = now
        recent_batch_order.append(batch_id)
        return False


def make_handler(token, out):
    class H(BaseHTTPRequestHandler):
        def _reply(self, code, text):
            body = text.encode()
            self.send_response(code)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            self._reply(200, "minisiem receiver ok\n")

        def do_POST(self):
            if self.path != "/ingest":
                return self._reply(404, "not found\n")
            if not hmac.compare_digest(self.headers.get("X-Token", ""), token):
                return self._reply(403, "bad token\n")
            try:
                n = int(self.headers.get("Content-Length", 0))
            except ValueError:
                return self._reply(400, "bad content-length\n")
            if n < 0 or n > 1_000_000:
                return self._reply(413, "too large\n")
            batch_id = self.headers.get("X-Batch-Id", "").strip()
            lines = self.rfile.read(n).decode("utf-8", "replace").splitlines()
            if batch_id and _is_duplicate_batch(batch_id):
                return self._reply(200, f"accepted 0 (duplicate batch)\n")
            good = []
            for raw in lines:
                c = clean(raw)
                if valid(c):
                    good.append(c)
            if good:
                with lock, open(out, "a", encoding="utf-8", newline="") as f:
                    f.write("\n".join(good) + "\n")
            print(f"[{self.client_address[0]}] accepted {len(good)}/{len(lines)} events")
            self._reply(200, f"accepted {len(good)}\n")

        def log_message(self, *args):
            pass
    return H


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--token", required=True, help="shared secret agents must send")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--out", default="live_events.csv")
    a = ap.parse_args()
    print(f"Receiver listening on 0.0.0.0:{a.port} -> {a.out}  (Ctrl+C to stop)")
    try:
        ThreadingHTTPServer(("0.0.0.0", a.port), make_handler(a.token, a.out)).serve_forever()
    except KeyboardInterrupt:
        pass
