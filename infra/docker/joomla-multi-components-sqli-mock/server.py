#!/usr/bin/env python3
"""Joomla com_advert (id) and com_jomdirectory (task=search&type) mock — SQL injection.

JMC_MODE:
  vuln     id is pasted into a query: extractvalue(1,concat(0x7e,A*B)) prints "XPATH syntax error: '~<A*B>'" (numeric
           context only), a quote prints "You have an error in your SQL syntax; ... near '<rest>'"
  vuln_old MySQL < 5.1 style: no EXTRACTVALUE, only the quote syntax error
  patched  id is cast to an integer, no error
  always   echo/honeypot: every request prints the syntax-error text quoting the whole query string
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("JMC_MODE", "patched")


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
        if u.path != "/joomla/index.php":
            return self._send(404, "Not found")
        q = parse_qs(u.query)
        opt = q.get("option", [""])[0]
        param = {"com_advert": "id", "com_jomdirectory": "type"}.get(opt)
        ident = q.get(param, [""])[0] if param else ""
        if param is None or (opt == "com_jomdirectory" and q.get("task", [""])[0] != "search"):
            return self._send(200, "<html><body>Joomla!</body></html>")
        err = ""
        if MODE == "always":
            err = "You have an error in your SQL syntax; check the manual near '%s'" % u.query
        elif MODE in ("vuln", "vuln_old"):
            m = re.fullmatch(r"1 AND extractvalue\(1,concat\(0x7e,(\d+)\*(\d+)\)\)", ident)
            if m and MODE == "vuln":
                err = "DB function failed: XPATH syntax error: '~%d'" % (int(m.group(1)) * int(m.group(2)))
            elif "'" in ident:
                err = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '%s' at line 1" % ident[ident.index("'"):]
        self._send(200, "<html><body>Joomla! faq %s</body></html>" % err)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
