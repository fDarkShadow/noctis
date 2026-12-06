#!/usr/bin/env python3
"""SonicWALL ViewPoint 6.0 SP2 scheduleProps.jsp scheduleID SQL injection mock (CVE-2011-5169).

vuln: scheduleID is concatenated into the query. The injected
  "order by 1, (select case when (A=B) then 1 else 1*(select table_name from
  information_schema.tables) end)=1" is really evaluated: a true condition renders the page,
  a false one hits the multi-row subquery and the page is an SQL error.
patched: scheduleID must be an integer; any other value renders the page without evaluating it.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote
from mocklib import serve

VULN = os.environ.get("VIEWPOINT_MODE", "patched") == "vuln"
PAGE = ("<html><head><title>SonicWALL ViewPoint</title></head><body><h1>Schedule Properties</h1>"
        "<h2>List of Reports</h2><a href='#'>Close</a></body></html>")
ERR = ("<html><body><h1>HTTP Status 500</h1><pre>java.sql.SQLException: "
       "Subquery returns more than 1 row</pre></body></html>")
COND = re.compile(r"case when \((-?\d+)=(-?\d+)(?:\+(\d+))?\)\s+then 1 else", re.I)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == "/sgms/login":
            self._send(200, "<html><title>SonicWALL ViewPoint</title><body>>SonicWALL ViewPoint Login</body></html>")
        elif u.path == "/sgms/reports/scheduledreports/configure/scheduleProps.jsp":
            sid = unquote(u.query.partition("scheduleID=")[2])
            if re.fullmatch(r"\d+", sid) or not VULN:
                self._send(200, PAGE)
                return
            m = COND.search(sid)
            if m and "information_schema.tables" in sid:
                a, b, plus = int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)
                if a == b + plus:
                    self._send(200, PAGE)
                else:
                    self._send(500, ERR)
            else:
                self._send(500, ERR)
        else:
            self._send(404, "Not found")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
