#!/usr/bin/env python3
"""PHP Address Book mock for CVE-2009-2608 (index.php alphabet SQL injection).

vuln:        "PHP Address Book 4.0.4" page; index.php evaluates the injected
             extractvalue(1,concat(0x7e,A*B)) in the quoted alphabet and prints MySQL's
             "XPATH syntax error: '~<A*B>'".
versiononly: same banner, database errors hidden.
patched:     "PHP Address Book 5.0"; alphabet is escaped. The page echoes the raw value
             back (reflector) -- must not count as a proof.
PAB_DIR (default "") serves the app under a sub-directory.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote

from mocklib import serve

MODE = os.environ.get("PAB_MODE", "patched")
BASE = os.environ.get("PAB_DIR", "").rstrip("/")
VERSION = "4.0.4" if MODE in ("vuln", "versiononly") else "5.0"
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
            raw = None
            for kv in u.query.split("&"):
                if kv.startswith("alphabet="):
                    raw = unquote(kv[len("alphabet="):])
            if raw is not None:
                if MODE == "vuln":
                    m = EV.search(raw)
                    if m:
                        prod = int(m.group(1)) * int(m.group(2))
                        return self._send(200, f"<b>Warning</b>: mysql_query(): XPATH syntax error: '~{prod}' in <b>index.php</b> on line 41")
                elif MODE == "patched":
                    return self._send(200, f"<html><body><p>no contacts starting with {raw}</p></body></html>")
            return self._send(200, f"<html><head><title>Address Book</title></head><body><h1>Address Book</h1><p>PHP Address Book {VERSION}</p></body></html>")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
