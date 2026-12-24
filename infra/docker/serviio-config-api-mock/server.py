#!/usr/bin/env python3
"""Serviio Configuration REST API mock (CVE-2017-20217), JSON shapes copied from Serviio 1.10.1.

SERVIIO_MODE
  vuln      /rest/application and /rest/remote-access answer without credentials
  nopass    same, no remote password set
  patched   /rest/remote-access requires authentication (401)
  other     the same JSON from a server that is not Serviio
  catchall  every path returns the application document
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("SERVIIO_MODE", "patched")
APP = '{"version":"1.10.1","edition":"PRO","license":{"type":"EVALUATION","expiresInMinutes":21599},"cdsAnonymousEnabled":false}'
SETTINGS = '"preferredRemoteDeliveryQuality":"MEDIUM","portMappingEnabled":false,"externalPort":23424,"externalSSLPort":23524}'


class Handler(BaseHTTPRequestHandler):
    def version_string(self):
        return "nginx" if MODE == "other" else "Linux UPnP/1.0 DLNADOC/1.50 Serviio/1.10.1"

    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html", extra=None):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        ct = "application/json; charset=UTF-8"
        if MODE == "catchall" or self.path == "/rest/application":
            return self._send(200, APP, ct)
        if self.path == "/rest/remote-access":
            if MODE == "patched":
                return self._send(401, '{"errorCode":401}', ct)
            pw = "" if MODE == "nopass" else '"remoteUserPassword":"mockpassword",'
            return self._send(200, "{" + pw + SETTINGS, ct)
        self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
