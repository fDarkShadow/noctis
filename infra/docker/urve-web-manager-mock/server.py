#!/usr/bin/env python3
"""URVE Web Manager: /_internal/redirect.php (SSRF) and /_internal/pc/vpro.php (localhost only, command injection).
URVE_MODE: vuln, patched (/_internal/ closed), sanitized (SSRF left, parameters escaped), catchall (same text for every URL)."""
import os
import re
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("URVE_MODE", "patched")

def vpro(query):
    """What the page does for a local request: returns the body, running the injected statements."""
    pw = urllib.parse.parse_qs(query).get("pass", [""])[0]
    if MODE == "vuln" and ";" in pw:
        cmd = pw.split(";", 1)[1]
        m = re.search(r"Start-Sleep -s (\d+)", cmd)
        if m:
            time.sleep(min(int(m.group(1)), 15))
        m = re.search(r"DownloadString\('([^']+)'\)", cmd)
        if m and not os.environ.get("URVE_NO_EGRESS"):
            try:
                urllib.request.urlopen(m.group(1), timeout=5).read()
            except OSError:
                pass
    return "<b>vPro request sent.<b>"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if MODE == "catchall":
            return self._send(200, "<b>vPro request sent.<b>")
        if not url.path.startswith("/_internal/"):
            return self._send(404, "Not found")
        if MODE == "patched":
            return self._send(403, "Forbidden")
        if url.path == "/_internal/pc/vpro.php":
            return self._send(200, "error")
        if url.path == "/_internal/redirect.php":
            target = urllib.parse.parse_qs(url.query).get("url", [""])[0]
            inner = urllib.parse.urlsplit(target)
            if inner.hostname == "127.0.0.1" and inner.port == 444 and inner.path == "/_internal/pc/vpro.php":
                return self._send(200, vpro(inner.query))
            return self._send(200, "")
        self._send(404, "Not found")

if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
