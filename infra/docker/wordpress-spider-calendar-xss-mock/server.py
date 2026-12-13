#!/usr/bin/env python3
"""WordPress Spider Calendar date XSS mock (no CVE).

WSC_MODE
  vuln      spidercalendarbig.php (also under /wordpress, plugin dir spider-calendar or calendar) reflects date unescaped; other pages do not reflect it
  patched   date is HTML-escaped
  catchall  every request reflects date unescaped (the absent-page control must keep it clean)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WSC_MODE", "patched")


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
        name = parse_qs(u.query).get("date", [""])[0]
        if MODE == "catchall":
            return self._send(200, "<html>" + name + "</html>")
        if u.path.endswith("/front_end/spidercalendarbig.php") and u.path.startswith(("/wp-content/plugins/spider-calendar/", "/wp-content/plugins/calendar/", "/wordpress/wp-content/plugins/spider-calendar/", "/wordpress/wp-content/plugins/calendar/")):
            shown = name if MODE == "vuln" else html.escape(name)
            return self._send(200, "<html>" + shown + "</html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
