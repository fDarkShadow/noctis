#!/usr/bin/env python3
"""Etomite CMS mock — CVE-2006-6048 (index.php id parameter SQL injection).

index.php?id=<v> builds ... WHERE etomite_site_content.id = '<v>'. A failed query prints
the statement and MySQL's error.

ETOMITE_MODE:
  vuln     unescaped id; syntax error on an odd number of quotes, EXTRACTVALUE evaluated (QoD 97).
  vuln_old unescaped id, but no EXTRACTVALUE (MySQL 5.0): quote probe only (QoD 75).
  patched  id escaped — never an error.
  any      echoes statement + error for ANY quote, even a balanced pair (must stay clean).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("ETOMITE_MODE", "patched")
DIRS = ("", "/etomite", "/cms")
ERR = ("You have an error in your SQL syntax; check the manual that corresponds to your "
       "MySQL server version for the right syntax to use near '%s' at line 1")
XPATH = "XPATH syntax error: '~%d'"
STMT = ("<b>Etomite encountered the following error</b><span id='sqlHolder'>SELECT * FROM "
        "etomite_site_content WHERE etomite_site_content.id = '%s'</span></b>")
XP = re.compile(r"extractvalue\(1,concat\(0x7e,(\d+)\*(\d+)\)\)", re.I)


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
        if not any(u.path == d + "/index.php" for d in DIRS):
            return self._send(404, "Not found")
        v = parse_qs(u.query, keep_blank_values=True).get("id", [""])[0]
        page = "<html><body>%s</body></html>"
        if MODE in ("vuln", "vuln_old"):
            m = XP.search(v)
            if m and MODE == "vuln":
                err = XPATH % (int(m.group(1)) * int(m.group(2)))
                return self._send(200, page % (err + STMT % v))
            if v.count("'") % 2 == 1:
                return self._send(200, page % (ERR % v + STMT % v))
        if MODE == "any" and "'" in v:
            return self._send(200, page % (ERR % v + STMT % v))
        return self._send(200, "<html><body><h1>Etomite page</h1></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
