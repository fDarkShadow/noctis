#!/usr/bin/env python3
"""Joomla Events Booking Pro mini calendar tooltip XSS mock under /joomla.

EBP_MODE:
  vuln     tootip.php decodes the base64 JSON "info" parameter and writes its "events" member unescaped
  patched  the events member is HTML-escaped
  echo     honeypot: every script of the tmpl directory does the same (witness suppresses)
"""
import base64
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("EBP_MODE", "patched")
TMPL = "/joomla/modules/mod_eb_v5_mini_calendar/tmpl/"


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
        if u.path == TMPL + "tootip.php" or (MODE == "echo" and u.path.startswith(TMPL)):
            raw = (parse_qs(u.query).get("info") or [""])[0]
            try:
                events = str(json.loads(base64.b64decode(raw)).get("events", ""))
            except Exception:
                events = ""
            if MODE == "patched":
                events = html.escape(events, quote=True)
            return self._send(200, "<html><body><div class=\"com_events_booking\">%s</div></body></html>" % events)
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
