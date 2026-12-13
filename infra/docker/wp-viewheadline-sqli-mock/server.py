#!/usr/bin/env python3
"""WordPress viewheadline.php mock — /wordpress/viewheadline.php?id=<value> SQL injection.

WPVH_MODE:
  vuln     id is pasted into a 23-column query: UNION SELECT 1,2,3,4,5,concat(0x4e4f43544953,A*B),7..23 shows NOCTIS<A*B>
  patched  id is cast to an integer, nothing computed
  always   echo/honeypot: prints the whole query string back (must stay clean)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("WPVH_MODE", "patched")
TAIL = ",".join(str(i) for i in range(7, 24))
PAT = re.compile(r"-9' union select 1,2,3,4,5,concat\(0x4e4f43544953,(\d+)\*(\d+)\)," + TAIL + r" from wp_users-- ")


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
        if u.path != "/wordpress/viewheadline.php":
            return self._send(404, "Not found")
        ident = parse_qs(u.query).get("id", [""])[0]
        out = ""
        if MODE == "always":
            out = u.query
        elif MODE == "vuln":
            m = PAT.fullmatch(ident)
            if m:
                out = "NOCTIS%d" % (int(m.group(1)) * int(m.group(2)))
        self._send(200, "<html><body>Headline <div>%s</div></body></html>" % out)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
