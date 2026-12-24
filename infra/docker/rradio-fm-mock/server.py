#!/usr/bin/env python3
"""R Radio FM transmitter mock (CVE-2024-58277).

RRADIO_MODE
  vuln      /system.cgi serves the settings page with the admin password to anyone
  patched   /system.cgi asks for authentication (401)
  catchall  every path serves the settings page (the absent-script control must catch it)
  empty     the password field is served empty
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("RRADIO_MODE", "patched")


def page(value):
    return ("<html><head><title>System Settings</title></head><body><form><table><tr>"
            "<td>Password for user 'admin'</td><td><input type=password name=pw size=10 maxlength=10 value=\"%s\"></td>"
            "</tr></table></form></body></html>" % value)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, page("mockpass"))
        if self.path.split("?")[0] == "/system.cgi":
            if MODE == "vuln":
                return self._send(200, page("mockpass"))
            if MODE == "empty":
                return self._send(200, page(""))
            return self._send(401, "Unauthorized")
        self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
