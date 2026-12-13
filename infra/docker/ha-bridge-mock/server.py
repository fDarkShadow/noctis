#!/usr/bin/env python3
# Mock for BWS Systems HA-Bridge (CVE-2018-12923) — unauthenticated /system/settings.
#
# The real bridge serves its configuration (config file path, listen port,
# UPnP device database, log size...) as JSON on /system/settings without any login.
#
# HABRIDGE_MODE
#   vuln    : /system/settings answers with the configuration JSON.
#   patched : /system/settings is refused (401), everything else is 404.
#   echo    : answers EVERY path with the configuration JSON (catch-all server) —
#             the feed's absent-path control must keep it from being reported.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("HABRIDGE_MODE", "patched")
SETTINGS = (
    '{"extrausers":[],"upnpconfigaddress":"192.168.1.20","serverport":80,'
    '"upnpresponseport":50000,"upnpdevicedb":"data/device.db","configfile":"data/habridge.config",'
    '"numberoflogmessages":512,"traceupnp":false,"secureupnpapi":false}'
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "echo":
            return self._send(200, SETTINGS)
        if path == "/system/settings":
            if MODE == "vuln":
                return self._send(200, SETTINGS)
            return self._send(401, '{"msg":"unauthorized"}')
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
