#!/usr/bin/env python3
"""WordPress + Events Manager calendar (CVE-2026-118203).

EM_MODE: vuln (7.4.10, renders the request's format), patched (7.4.11, drops it), noevent (7.4.10, empty month),
echo (not the plugin: reflects the query string as it is).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("EM_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        if url.path == "/wp-content/plugins/events-manager/readme.txt" and MODE != "echo":
            version = "7.4.11" if MODE == "patched" else "7.4.10"
            self._send(200, f"=== Events Manager - Calendar, Bookings ===\nStable tag: {version}\n", "text/plain")
        elif url.path == "/" and MODE == "echo":
            self._send(200, f'<div class="em-cal-event">{q.get("format", "")}</div>')
        elif url.path == "/" and q.get("ajaxCalendar") and q.get("em_ajax"):
            pill = MODE != "noevent" and q.get("calendar_event_style") == "pill"
            text = q.get("format", "").replace("#_EVENTID", "1") if MODE == "vuln" else "Probe"
            event = f'<div class="em-cal-event"><div>{text}</div></div>' if pill else ""
            self._send(200, f'<div class="em em-view-container"><section class="em-cal-days">{event}</section></div>')
        elif url.path == "/":
            self._send(200, '<html><head><meta name="generator" content="WordPress 6.6.2"></head></html>')
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
