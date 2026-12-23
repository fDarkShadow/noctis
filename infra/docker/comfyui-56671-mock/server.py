#!/usr/bin/env python3
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# ComfyUI: /system_stats, /experiment/models and the model preview route (0.27.0 traversable, 0.28.0 answers 403).
import posixpath
from urllib.parse import unquote

MODE = os.environ.get("COMFY_MODE", "patched")
VERSION = os.environ.get("COMFY_VERSION", "0.27.0" if MODE == "vuln" else "0.28.0")
PREFIX = "/experiment/models/preview/checkpoints/0/"
WEBP = b"RIFF\x10\x00\x00\x00WEBPVP8 " + bytes(16)


class Handler(BaseHTTPRequestHandler):

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", headers=()):
        if not isinstance(body, bytes):
            body = (body if isinstance(body, str) else json.dumps(body, separators=(",", ":"))).encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if os.environ.get("COMFY_OTHER"):
            return self._send(200, {"system": {"os": "linux"}})
        if self.path == "/system_stats":
            return self._send(200, {"system": {"os": "linux", "comfyui_version": VERSION}})
        if self.path == "/experiment/models":
            return self._send(200, [{"name": "checkpoints", "folders": [], "extensions": []}])
        if self.path.startswith(PREFIX):
            if os.environ.get("COMFY_ANY_IMAGE"):
                return self._send(200, WEBP, "image/webp")
            name = posixpath.normpath(unquote(self.path[len(PREFIX):]))
            if name.startswith(".."):
                if MODE != "vuln":
                    return self._send(403, "", "text/plain")
                if name == "../../input/example.png" and not os.environ.get("COMFY_NO_EXAMPLE"):
                    return self._send(200, WEBP, "image/webp")
        self._send(404, "", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)

