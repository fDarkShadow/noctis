#!/usr/bin/env python3
# Mock for CVE-2020-25073 — Apache mod_status page at /server-status.
#
# APACHE_MODE
#   vuln     : GET /server-status -> 200 mod_status report; other paths 404.
#   patched  : /server-status -> 403 (Require local).
#   catchall : every path (the control included) -> 200 with the status report (clean).
#   lookalike: /server-status -> 200 page that quotes "Apache Server Status" in prose but
#              has no "Server Version:" line (clean).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("APACHE_MODE", "patched")

STATUS = (
    b"<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 3.2 Final//EN\">\n"
    b"<html><head>\n<title>Apache Status</title>\n</head><body>\n"
    b"<h1>Apache Server Status for freedombox (via 127.0.0.1)</h1>\n"
    b"<dl><dt>Server Version: Apache/2.4.46 (Debian) OpenSSL/1.1.1h</dt>\n"
    b"<dt>Server MPM: event</dt>\n<dt>Server Built: 2020-08-25T20:08:42</dt></dl><hr />\n"
    b"<dl><dt>Current Time: Friday, 11-Dec-2026 21:00:00 UTC</dt>\n"
    b"<dt>Server uptime:  3 days 1 hour 2 minutes 3 seconds</dt>\n</dl>\n</body></html>\n"
)
LOOKALIKE = (
    b"<html><head><title>Docs</title></head><body>"
    b"<p>The Apache Server Status page is described in the mod_status manual.</p></body></html>"
)


class Handler(BaseHTTPRequestHandler):
    sys_version = ""
    server_version = "Apache/2.4.46 (Debian)"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=ISO-8859-1"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "catchall":
            self._send(200, STATUS)
        elif MODE == "vuln" and path == "/server-status":
            self._send(200, STATUS)
        elif MODE == "lookalike" and path == "/server-status":
            self._send(200, LOOKALIKE)
        elif path == "/server-status":
            self._send(403, b"<html><body><h1>Forbidden</h1></body></html>")
        else:
            self._send(404, b"<html><body><h1>Not Found</h1></body></html>")

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
