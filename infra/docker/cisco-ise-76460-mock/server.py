#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ISE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", headers=()):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        cookie = self.headers.get("Cookie", "")
        listing = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                   '<activeList noOfActiveSession="0"/>')
        if MODE == "wrapped":
            listing = "<activeSessionListResult/>"
            listing = '<?xml version="1.0" encoding="UTF-8"?>' + listing
        if MODE == "other" or self.path != "/admin/API/mnt/Session/ActiveList":
            self._send(404, "Not found")
        elif MODE == "open" or (MODE in ("vuln", "wrapped") and cookie.startswith("APPSESSIONID=")):
            self._send(200, listing, "application/xml")
        else:
            self._send(401, "<html>HTTP Status 401 - Unauthorized</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
