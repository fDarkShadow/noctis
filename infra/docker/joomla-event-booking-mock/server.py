#!/usr/bin/env python3
"""Joomla Event Booking weekly calendar date SQL injection mock (no CVE).

EVB_MODE
  vuln      a date containing a quote makes the page print the SQL error with the date inside (valid date: no error)
  patched   the date is validated, never an SQL error
  always    every request prints the SQL error (the valid-date control suppresses it)
  joomla    like vuln, but only under /joomla
"""
import os
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("EVB_MODE", "patched")
ERR = ("<div>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version "
       "for the right syntax to use near '%s' at line 1</div><div>1064 - Error: 1064</div>"
       "<pre>SELECT * FROM #__eb_events AS a WHERE a.event_date = '%s'</pre>")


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
        prefix = "/joomla" if MODE == "joomla" else ""
        if u.path != prefix + "/index.php":
            return self._send(404, "Not found")
        q = parse_qs(u.query)
        date = q.get("date", [""])[0]
        page = "<html><h1>Calendar</h1>%s</html>"
        if MODE == "always" or (MODE in ("vuln", "joomla") and "'" in date):
            self._send(200, page % (ERR % (date, date)))
        else:
            self._send(200, page % "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
