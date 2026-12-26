#!/usr/bin/env python3
import os
import re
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
        if MODE in ("legacy_vuln", "legacy_patched", "catchall"):
            return self._legacy()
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

    # CVE-2024-25164: the 2.0.x /download router, which joins both URL parts into a file path.
    def _legacy(self):
        passwd = "root:x:0:0:root:/root:/bin/bash\n"
        if MODE == "catchall":
            return self._send(200, passwd, "text/plain")
        # 2.1.0: no file path any more, the parts are a model name and a document id.
        if MODE == "legacy_patched" and self.path.startswith("/download/"):
            return self._send(400, '{"success":false,"result":null,"message":"Invalid ID"}')
        if re.fullmatch(r"/download/[^/]+/(\.\.%2f)+etc%2fpasswd", self.path):
            return self._send(200, passwd, "application/octet-stream")
        if self.path.startswith("/download/"):
            return self._send(500, '{"success":false,"message":"couldn\'t find file"}')
        return self._send(404, '{"success":false,"message":"Api url doesn\'t exist "}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
