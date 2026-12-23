#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("IDURAR_MODE", "patched")
PATCHED_401 = '{"success":false,"result":null,"message":"No authentication token, authorization denied.","jwtExpired":true}'
ZERO = "000000000000000000000000"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = self.path.split("?")[0].strip("/").split("/")
        if MODE == "other":
            return self._send(200, "<html><title>Welcome</title></html>", "text/html")
        if len(parts) != 3 or parts[0] != "download":
            return self._send(404, '{"success":false,"message":"Api url doesn\'t exist "}')
        if MODE != "vuln":
            return self._send(401, PATCHED_401)
        model = parts[1][:1].upper() + parts[1][1:]
        if model != "Invoice":
            return self._send(404, '{"success":false,"result":null,"message":"Model \'%s\' does not exist"}' % model)
        if parts[2] == "invoice-%s.pdf" % ZERO:
            return self._send(400, '{"success":false,"result":null,"message":"Required fields are not supplied"}')
        return self._send(400, '{"success":false,"result":null,"message":"Invalid ID"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
