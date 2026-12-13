#!/usr/bin/env python3
"""Joomla com_memorix mock: index.php?option=com_memorix&task=result&searchplugin=categorie&cp=<expr> SQL injection.

MX_MODE:
  vuln     cp is pasted into a query: extractvalue(1,concat(0x7e,A*B)) prints "XPATH syntax error: '~<A*B>'";
           any other non-numeric cp prints "You have an error in your SQL syntax ... near '<cp>'"
  vuln_s   same, but extractvalue is unavailable (plain syntax error only)
  patched  cp is cast to an integer, no error
  always   echo/honeypot: prints the whole query string back and a fake SQL error for every request (must stay clean)
  other    not Joomla (no marker), otherwise vuln_s behaviour
MX_DIR   install folder, default "" (web root); "/joomla" supported.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MX_MODE", "patched")
DIR = os.environ.get("MX_DIR", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != DIR + "/index.php":
            return self._send(404, "Not found")
        q = parse_qs(u.query)
        cp = q.get("cp", [""])[0]
        out = ""
        if MODE == "always":
            out = "You have an error in your SQL syntax SQL-INJECTION-TEST " + u.query
        elif MODE in ("vuln", "vuln_s", "other") and not re.fullmatch(r"\d+", cp):
            x = re.fullmatch(r"extractvalue\(1,concat\(0x7e,(\d+)\*(\d+)\)\)", cp)
            if x and MODE == "vuln":
                out = "DB function failed: XPATH syntax error: '~%d'" % (int(x.group(1)) * int(x.group(2)))
            else:
                out = "You have an error in your SQL syntax; check the manual near '%s' at line 1" % cp
        marker = "" if MODE == "other" else "Joomla! "
        self._send(200, "<html><body>%smemorix result <div>%s</div></body></html>" % (marker, out))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
