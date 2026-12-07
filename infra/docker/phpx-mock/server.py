#!/usr/bin/env python3
"""PHPX mock for CVE-2008-5000 (news.php news_id SQL injection).

vuln:        "Powered by PHPX 3.5.16"; news.php evaluates the injected
             extractvalue(1,concat(0x7e,A*B)) and prints MySQL's
             "XPATH syntax error: '~<A*B>'" (numeric and quoted contexts).
versiononly: same banner, but database errors are hidden (news.php just renders).
patched:     "Powered by PHPX 3.6.0"; news_id is cast to an integer. The page echoes
             the raw news_id back (reflector) — must not count as a proof.
PHPX_DIR (default "") serves the app under a sub-directory.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote

from mocklib import serve

MODE = os.environ.get("PHPX_MODE", "patched")
BASE = os.environ.get("PHPX_DIR", "").rstrip("/")
VERSION = "3.5.16" if MODE in ("vuln", "versiononly") else "3.6.0"
EV = re.compile(r"extractvalue\(\s*1\s*,\s*concat\(\s*0x7e\s*,\s*(\d+)\s*\*\s*(\d+)\s*\)\s*\)", re.I)


class Handler(BaseHTTPRequestHandler):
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
        u = urlsplit(self.path)
        path = u.path
        if not path.startswith(BASE + "/") and path != BASE:
            return self._send(404, "Not found")
        path = path[len(BASE):] or "/"
        if path in ("/", "/index.php"):
            return self._send(200, f"<html><body><h1>PHPX</h1><p>Powered by <a href='#'>PHPX {VERSION}</a></p></body></html>")
        if path == "/news.php":
            raw = ""
            for kv in u.query.split("&"):
                if kv.startswith("news_id="):
                    raw = unquote(kv[len("news_id="):])
            if MODE == "vuln":
                m = EV.search(raw)
                if m:
                    prod = int(m.group(1)) * int(m.group(2))
                    return self._send(200, f"<b>Warning</b>: mysql_query(): XPATH syntax error: '~{prod}' in <b>news.php</b> on line 12")
                return self._send(200, "<html><body><h2>News 1</h2><p>Hello</p></body></html>")
            if MODE == "patched":
                return self._send(200, f"<html><body><h2>News</h2><p>no such item: {raw}</p></body></html>")
            return self._send(200, "<html><body><h2>News 1</h2><p>Hello</p></body></html>")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
