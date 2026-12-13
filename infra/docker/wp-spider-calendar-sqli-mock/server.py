#!/usr/bin/env python3
"""WordPress Spider Calendar mock — /wordpress/wp-content/plugins/<spider-calendar|calendar>/front_end/spidercalendarbig_seemore.php?calendar_id=<value>.

WPSC_MODE:
  vuln     calendar_id is pasted into a 17-column query: UNION SELECT 1,1,1,1,concat(0x4e4f43544953,A*B),1... prints NOCTIS<A*B>
  patched  calendar_id is cast to an integer, nothing computed
  always   echo/honeypot: prints the whole query string back (must stay clean)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("WPSC_MODE", "patched")
PATHS = ("/wordpress/wp-content/plugins/spider-calendar/front_end/spidercalendarbig_seemore.php",
         "/wordpress/wp-content/plugins/calendar/front_end/spidercalendarbig_seemore.php")
UNION = re.compile(r"null union all select 1,1,1,1,concat\(0x4e4f43544953,(\d+)\*(\d+)\)(,1){12} -- -", re.I)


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
        if u.path not in PATHS:
            return self._send(404, "Not found")
        ident = parse_qs(u.query).get("calendar_id", [""])[0]
        out = ""
        if MODE == "always":
            out = u.query
        elif MODE == "vuln":
            m = UNION.fullmatch(ident)
            if m:
                out = "NOCTIS%d" % (int(m.group(1)) * int(m.group(2)))
        self._send(200, "<html><body>Calendar <div>%s</div></body></html>" % out)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
