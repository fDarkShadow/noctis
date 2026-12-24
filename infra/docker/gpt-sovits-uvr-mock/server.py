#!/usr/bin/env python3
"""GPT-SoVITS WebUI mock: the Gradio /config document (CVE-2025-71429).

UVR_MODE: vuln (UVR5 WebUI), webui (main WebUI), nomodel (UVR5 without any model), patched (login required), other (another Gradio app
with a uvr_convert function).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("UVR_MODE", "patched")


def config():
    models = [] if MODE == "nomodel" else [["HP2_all_vocals", "HP2_all_vocals"]]
    title, api = {
        "nomodel": ("UVR5 WebUI", "uvr_convert"),
        "vuln": ("UVR5 WebUI", "uvr_convert"),
        "webui": ("GPT-SoVITS WebUI", "change_uvr5"),
        "other": ("Audio Toolbox", "uvr_convert"),
    }[MODE]
    return {
        "version": "4.44.1",
        "components": [{"id": 8, "type": "dropdown", "props": {"choices": models}}, {"id": 16, "type": "radio", "props": {"choices": [["mp3", "mp3"], ["m4a", "m4a"]]}}],
        "title": title,
        "dependencies": [{"api_name": api, "inputs": [8, 9], "outputs": [21]}],
    }


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, doc):
        body = json.dumps(doc, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/config":
            return self._send(404, {"detail": "Not Found"})
        if MODE == "patched":
            return self._send(401, {"detail": "Not authenticated"})
        self._send(200, config())


if __name__ == "__main__":
    serve(Handler, HTTPServer)
