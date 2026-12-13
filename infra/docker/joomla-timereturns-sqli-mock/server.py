#!/usr/bin/env python3
"""Joomla com_timereturns mock — index.php?option=com_timereturns&view=timereturns&id=<value> SQL injection.

TR_MODE:
  vuln     id is pasted into a six-column query: UNION SELECT concat(0x4e4f43544953,A*B),2,3,4,5,6 shows NOCTIS<A*B>;
           extractvalue(1,concat(0x7e,A*B)) prints "XPATH syntax error: '~<A*B>'"
  vuln_x   same, but the UNION is rejected (column count) so only the XPath error proves it
  patched  id is cast to an integer, no error, nothing computed
  always   echo/honeypot: prints the whole query string back (must stay clean)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("TR_MODE", "patched")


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
        ident = q.get("id", [""])[0]
        out = ""
        if MODE == "always":
            out = u.query
        elif MODE in ("vuln", "vuln_x"):
            m = re.fullmatch(r"-7 UNION ALL SELECT concat\(0x4e4f43544953,(\d+)\*(\d+)\),2,3,4,5,6-- -", ident)
            x = re.fullmatch(r"1 AND extractvalue\(1,concat\(0x7e,(\d+)\*(\d+)\)\)", ident)
            if m and MODE == "vuln":
                out = "NOCTIS%d" % (int(m.group(1)) * int(m.group(2)))
            elif x:
                out = "DB function failed: XPATH syntax error: '~%d'" % (int(x.group(1)) * int(x.group(2)))
        self._send(200, "<html><body>Joomla! time returns <div>%s</div></body></html>" % out)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
