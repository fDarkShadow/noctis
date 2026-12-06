#!/usr/bin/env python3
"""ColdCalendar mock — CVE-2010-4910 (EventID SQL injection).

Emulates index.cfm?fuseaction=ViewEventDetails&EventID=... . In vuln mode the
raw EventID is placed in the query: a non-boolean condition makes ColdFusion
print "Error Executing Database Query" quoting the statement.

COLDCAL_MODE:
  vuln     unescaped EventID, error page shown (QoD 75).
  patched  cfqueryparam / integer check — invalid value gives a plain message.
  other    not ColdCalendar: every request answers a generic error page for
           anything but a number (must stay clean).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("COLDCAL_MODE", "patched")
DIRS = ("", "/coldcal", "/coldcalendar")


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
        if u.path not in [d + "/index.cfm" for d in DIRS]:
            return self._send(404, "Not found")
        q = parse_qs(u.query, keep_blank_values=True)
        title = "Welcome" if MODE == "other" else "ColdCalendar"
        if q.get("fuseaction", [""])[0] != "ViewEventDetails":
            return self._send(200, "<html><head><title>%s</title></head><body>Calendar</body></html>" % title)
        eid = q.get("EventID", [""])[0]
        ok = re.fullmatch(r"\d+( and 1=1)?", eid) is not None
        if ok:
            return self._send(200, "<html><head><title>%s</title></head><body>Event 1</body></html>" % title)
        if MODE == "vuln":
            return self._send(500, "<html><head><title>ColdCalendar</title></head><body><h2>Error Occurred While Processing Request</h2>"
                              "Error Executing Database Query. Syntax error converting the value to a bit column.<br>"
                              "SQL: SELECT * FROM Events WHERE EventID = %s</body></html>" % eid)
        return self._send(200, "<html><head><title>%s</title></head><body>Invalid event</body></html>" % title)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
