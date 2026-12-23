#!/usr/bin/env python3
# Mock of the Gremlin Server HTTP endpoint. GREMLIN_MODE=vuln (3.7.7), patched (3.7.8), typed (3.6.8, typed GraphSON reply) or auth (401).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("GREMLIN_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        script = parse_qs(urlsplit(self.path).query).get("gremlin", [""])[0]
        if MODE == "auth":
            return self._send(401, "")
        if "Gremlin.version()" not in script:
            return self._send(400, '{"message":"no gremlin script supplied"}')
        version = {"vuln": "3.7.7", "typed": "3.6.8"}.get(MODE, "3.7.8")
        data = '["noctis42-%s"]' % version
        if MODE == "typed":
            data = '{"@type":"g:List","@value":%s}' % data
        self._send(200, '{"requestId":"204a8a31-7cc9-4a1e-8693-31bc76318a59","status":{"message":"","code":200,'
                        '"attributes":{}},"result":{"data":%s,"meta":{}}}' % data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
