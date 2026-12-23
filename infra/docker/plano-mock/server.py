#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("PLANO_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
KEY = "sk-NOCTISMOCKKEY0000" if VARIANT != "nokey" else ""
WASM = "llm_gateway.wasm" if VARIANT != "other" else "other_filter.wasm"
DUMP = ('{\n "configs": [\n  {\n   "@type": "type.googleapis.com/envoy.admin.v3.BootstrapConfigDump"\n  },\n'
        '  {"filename": "/etc/envoy/proxy-wasm-plugins/%s",\n'
        '   "value": "model_providers:\\n- access_key: %s\\n  default: true\\n  model: gpt-4o-mini\\n"}\n ]\n}\n') % (WASM, KEY)



class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body="", ct="text/html", headers=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def route(self):
        # patched: admin interface not reachable from the network
        if VULN and self.path == "/config_dump":
            return self._send(200, DUMP, "application/json")
        self._send(404, "Not found")

    def do_GET(self): self.route()

    def do_POST(self):
        self.data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        self.route()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
