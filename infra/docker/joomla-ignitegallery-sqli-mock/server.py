#!/usr/bin/env python3
"""Joomla com_ignitegallery mock — index.php?option=com_ignitegallery&task=view&gallery=<value> SQL injection.

IGG_MODE:
  vuln     gallery is pasted into a ten-column query: UNION SELECT 1,2,concat(0x4e4f43544953,A*B),4..10 shows NOCTIS<A*B>;
           extractvalue(1,concat(0x7e,A*B)) prints "XPATH syntax error: '~<A*B>'"
  vuln_x   same, but the UNION is rejected (column count) so only the XPath error proves it
  patched  gallery is cast to an integer, no error, nothing computed
  always   echo/honeypot: prints the whole query string back (must stay clean)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("IGG_MODE", "patched")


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
        ident = q.get("gallery", [""])[0]
        out = ""
        if MODE == "always":
            out = u.query
        elif MODE in ("vuln", "vuln_x"):
            m = re.fullmatch(r"-1 UNION ALL SELECT 1,2,concat\(0x4e4f43544953,(\d+)\*(\d+)\),4,5,6,7,8,9,10-- -", ident)
            x = re.fullmatch(r"1 AND extractvalue\(1,concat\(0x7e,(\d+)\*(\d+)\)\)", ident)
            if m and MODE == "vuln":
                out = "NOCTIS%d" % (int(m.group(1)) * int(m.group(2)))
            elif x:
                out = "DB function failed: XPATH syntax error: '~%d'" % (int(x.group(1)) * int(x.group(2)))
        self._send(200, "<html><body>Joomla! ignite gallery <div>%s</div></body></html>" % out)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
