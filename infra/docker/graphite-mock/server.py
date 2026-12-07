#!/usr/bin/env python3
# Mock for Graphite (graphite-web 0.9.5 - 0.9.10) — CVE-2013-5093
# POST /render/local unpickles the request body, so a pickled os.system call
# runs a shell command as the web user.
#
# GET /  serves the "Graphite Browser" page; GET /render/local answers 500
# (the view fails without a pickled body), like the real application.
# The pickle simulator only honours `S'<cmd>'` string operands; the command goes
# through a tiny shell simulator: `sleep N` (capped at 15 s) and
# `wget ... http://<url>` (the URL is fetched, body discarded); $() substituted
# innermost first. No subprocess / os.system / exec / eval / file I/O.
#
# Modes (GRAPHITE_MODE env):
#   vuln    — the pickled command runs before the 500 is sent.
#   patched — /render/local no longer exists (404), nothing runs.
#   nosink  — Graphite Browser + 500 on /render/local, but the body is never
#             unpickled (fast 500) — the time probes must not fire.
#   tarpit  — nothing runs, but every POST /render/local takes 6 s.
import os
import re
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("GRAPHITE_MODE", "patched")

INDEX = "<html><head><title>Graphite Browser</title></head><body>Graphite</body></html>\n"
ERR = "<html><body><h1>Server Error (500)</h1></body></html>\n"


def _fetch(url):
    try:
        urllib.request.urlopen(url, timeout=5).read()
    except Exception:
        pass


def _run_cmd(cmd):
    cmd = cmd.strip()
    m = re.fullmatch(r"sleep\s+(\d+)", cmd)
    if m:
        time.sleep(min(int(m.group(1)), 15))
        return ""
    if cmd.startswith("wget "):
        u = re.search(r"http://[^\s']+", cmd)
        if u:
            _fetch(u.group(0))
    return ""


def sh_subst(s):
    guard = 0
    while guard < 100:
        m = re.search(r"\$\(([^()]*)\)", s)
        if not m:
            break
        s = s[: m.start()] + _run_cmd(sh_subst(m.group(1))) + s[m.end():]
        guard += 1
    return s


def unpickle(body):
    # protocol 0: only `cposix\nsystem` + `S'<cmd>'` + REDUCE is simulated
    if "cposix\nsystem\n" not in body or "\nR" not in body:
        return
    m = re.search(r"\(S'([^'\n]*)'", body)
    if m:
        sh_subst("$(" + m.group(1) + ")")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/":
            self._send(200, INDEX)
        elif path == "/render/local" and MODE != "patched":
            self._send(500, ERR)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        path = urlsplit(self.path).path
        n = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(n).decode("latin-1") if n else ""
        if path != "/render/local" or MODE == "patched":
            self._send(404, "Not found")
            return
        if MODE == "vuln":
            unpickle(body)
        elif MODE == "tarpit":
            time.sleep(6)
        self._send(500, ERR)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
