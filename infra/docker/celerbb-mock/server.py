#!/usr/bin/env python3
"""CelerBB mock — CVE-2009-0711 (viewforum.php id SQLi).

CELERBB_MODE:
  vuln     id quote -> UNION SELECT with CONCAT(0x4e4f43544953,a*b,0x454e44) evaluated, product printed in the forum row.
  patched  id cast to int, input never executed.
  other    generic reflector: every .php path echoes its raw query and never evaluates (must stay clean).
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("CELERBB_MODE", "patched")
DIRS = ("/forum",)
UNION = re.compile(r"(?i)^[^']*'\s*UNION\s+ALL\s+SELECT\s+1,2,CONCAT\(0x4e4f43544953,(\d+)\*(\d+),0x454e44\),4,5,6,7,8\s*#?$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query, keep_blank_values=True)
        if MODE == "other" and u.path.endswith(".php"):
            return self._send(200, "<html><body>%s</body></html>" % html.escape(u.query))
        if u.path in [d + "/main.php" for d in DIRS]:
            return self._send(200, "<html><body><h1>Celer - Bulletin Board</h1><li id=\"register\"><a href=\"register.php\">Register</a></li></body></html>")
        if u.path in [d + "/viewforum.php" for d in DIRS]:
            val = q.get("id", [""])[0]
            m = UNION.match(val) if MODE == "vuln" else None
            if m:
                prod = int(m.group(1)) * int(m.group(2))
                return self._send(200, "<html><body><table><tr><th>NOCTIS%dEND</th></tr></table></body></html>" % prod)
            return self._send(200, "<html><body><p>Forum %s</p></body></html>" % (re.sub(r"\D", "", val) or "none"))
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
