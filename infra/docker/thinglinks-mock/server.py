#!/usr/bin/env python3
"""ThingLinks web interface in front of the TDS service (/api/tds).

THINGLINKS_MODE is vuln / patched / other (a catch-all site answering every request alike).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("THINGLINKS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json;charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        route = "/api/tds/anyUser/tds/getDataInRangeOrLastRecord?tableName="
        if MODE == "other":
            return self._send(200, '{"code":-1,"msg":"Query failed: unknown request"}')
        if MODE == "vuln" and self.path == route:
            return self._send(200, '{"code":-1,"data":null,"msg":"Query failed: Table name cannot be blank","isSuccess":false}')
        return self._send(404, '{"code":404,"msg":"No static resource"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
