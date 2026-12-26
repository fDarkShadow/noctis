#!/usr/bin/env python3
# ChuanhuChatGPT mock (CVE-2024-2217): the Gradio /file= route of the application folder.
# CHUANHU_MODE: vuln | patched (config.json blocked) | login (login required) | other (catch-all page)
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CHUANHU_MODE", "patched")
MANIFEST = '{"name": "川虎Chat", "description": "川虎Chat - \\nChuanhu Chat - Lightweight and User-friendly Web-UI for LLMs"}'
CONFIG = '{\n    // API keys\n    "openai_api_key": "sk-NOCTIS-MOCK",\n    "users": []\n}\n'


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
        if MODE == "other":
            return self._send(200, '<html>Welcome, "openai_api_key": set yours</html>', "text/html")
        if MODE == "login":
            return self._send(401, '{"detail":"Not authenticated"}')
        if self.path == "/file=web_assets/manifest.json":
            return self._send(200, MANIFEST)
        if self.path == "/file=config.json":
            if MODE == "vuln":
                return self._send(200, CONFIG)
            return self._send(403, '{"detail":"File not allowed: config.json."}')
        return self._send(404, '{"detail":"Not Found"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
