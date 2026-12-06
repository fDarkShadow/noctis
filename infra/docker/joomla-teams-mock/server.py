#!/usr/bin/env python3
"""Mock for CVE-2010-4941 (Joomla! com_teams PlayerID SQL injection, player save action).
TEAMS_MODE:
  vuln     POST index.php?option=com_teams&task=save: PlayerID goes into SQL unescaped; a derived-table
           "(select * from (select(sleep(n)))x)" sleeps n s once (the injected AND is false: no row written).
  patched  PlayerID is cast to int: same page, no delay.
Any other option= is a Joomla "Component not found" 404 (the feed's presence gate)."""
import os, re, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
from mocklib import serve

VULN = os.environ.get("TEAMS_MODE", "patched") == "vuln"
SLEEP_RE = re.compile(r"\(\s*select\s+\*\s+from\s+\(\s*select\s*\(\s*sleep\(\s*(\d+)\s*\)\s*\)\s*\)\s*\w+\s*\)", re.I)
PAGE = "<html><head><title>Teams</title></head><body><h1>Team roster</h1></body></html>\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def _handle(self, form):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        q.update(form)
        if u.path not in ("/index.php", "/joomla/index.php"):
            return self._send(404, "Not found")
        if q.get("option") != ["com_teams"]:
            return self._send(404, "Component not found")
        if VULN and q.get("task") == ["save"]:
            m = SLEEP_RE.search(q.get("PlayerID", [""])[0])
            if m:
                time.sleep(int(m.group(1)))
        self._send(200, PAGE)

    def do_GET(self):
        self._handle({})

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        self._handle(parse_qs(self.rfile.read(n).decode("latin-1")))


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
