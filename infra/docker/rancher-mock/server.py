#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# vuln: Rancher before 2.10.3. patched: 2.10.3. catchall: every path returns the collection.
MODE = os.environ.get("RANCHER_MODE", "patched")

COLLECTION = ('{"type":"collection","links":{},"actions":{},"pagination":{"limit":1000,"total":1},'
              '"resourceType":"authToken","data":[{"id":"mock","type":"authToken","token":"MOCK",'
              '"expiresAt":"2030-01-01T00:00:00Z"}]}')

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall":
            self._send(200, COLLECTION)
        elif self.path != "/v3-public/authTokens":
            self._send(404, '{"baseType":"error","code":"NotFound","status":404,"type":"error"}')
        elif MODE == "vuln":
            self._send(200, COLLECTION)
        else:
            self._send(405, '{"baseType":"error","code":"MethodNotAllow","message":"Method GET not supported",'
                            '"status":405,"type":"error"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
