#!/usr/bin/env python3
"""WordPress Car Park Booking booking page mock (CVE-2017-20243).

CPB_MODE
  vuln     space_id "N AND SLEEP(s)" sleeps s seconds when space N (9) exists
  patched  space_id is cast to an integer: never sleeps
  slow     every reply takes 7 seconds, whatever is asked
  flat     any request holding SLEEP takes 7 seconds, whatever the value (a filter or WAF delay)
  nowp     injectable, but not a WordPress page
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("CPB_MODE", "patched")
PAGE = '<html><head><link rel="stylesheet" href="/wp-content/themes/x/style.css"></head><body>Booking step 3</body></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html", extra=None):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path != "/booking-page/":
            return self._send(404, "Not Found")
        sid = parse_qs(parts.query).get("space_id", [""])[0]
        m = re.fullmatch(r"(\d+) AND SLEEP\((\d+)\)", sid)
        if MODE == "slow" or (MODE == "flat" and "SLEEP" in sid):
            time.sleep(7)
        elif MODE in ("vuln", "nowp") and m and m.group(1) == "9":
            time.sleep(min(int(m.group(2)), 10))
        self._send(200, "<html><body>Booking</body></html>" if MODE == "nowp" else PAGE)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
