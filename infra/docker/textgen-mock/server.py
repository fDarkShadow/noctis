#!/usr/bin/env python3
# Mock of text-generation-webui's grammar dropdown (Gradio /config and /call API),
# CVE-2026-35485. Reply shapes recorded from the 4.37.2+custom.12 / custom.14 builds.
# TEXTGEN_MODE: vuln (value joined to the grammar directory unchecked) |
#   patched (value outside the choices: SSE error) | other (another Gradio app)
# TEXTGEN_OS: linux | windows
# /config also lists the model loader, and (vuln) the trust-remote-code checkbox removed in 3.15
# (CVE-2025-12487 / CVE-2025-12488). TEXTGEN_TRUST=1/0 overrides that default.
# TEXTGEN_TITLE: page title (releases up to 3.11 used lowercase); TEXTGEN_LOADERS: loader choices.
import json
import posixpath
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TEXTGEN_MODE", "patched")
OS = os.environ.get("TEXTGEN_OS", "linux")
CHOICES = ["None", "json.gbnf"]
FILES = ({"etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/bin/sh\n"}
         if OS == "linux" else {"Windows/win.ini": "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"})
CALLS = {}
TRUST = os.environ.get("TEXTGEN_TRUST", "1" if MODE == "vuln" else "0") == "1"
LOADERS = os.environ.get("TEXTGEN_LOADERS", "llama.cpp,Transformers").split(",")
MODEL_TAB = [{"type": "dropdown", "props": {"label": "Model loader", "choices": [[x, x] for x in LOADERS]}}] if MODE != "other" else []
if TRUST and MODE != "other":
    MODEL_TAB.append({"id": 424, "type": "checkbox", "props": {"value": False, "label": "trust-remote-code", "interactive": False}})
LABEL = "Load grammar from file (.gbnf)" if MODE != "other" else "Choose a voice"
CONFIG = json.dumps({
    "version": "4.37.2+custom.12" if MODE != "patched" else "4.37.2+custom.14",
    "title": os.environ.get("TEXTGEN_TITLE", "Text Generation Web UI") if MODE != "other" else "Voice demo",
    "components": [{"type": "dropdown", "props": {"label": LABEL, "choices": CHOICES}}] + MODEL_TAB,
    "dependencies": [{"id": 0, "api_name": "load_grammar" if MODE != "other" else "speak"}],
}, separators=(",", ":"))

class Base(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")

    def _404(self):
        self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")


class Handler(Base):
    def do_GET(self):
        if self.path == "/config":
            return self._send(200, CONFIG, "application/json")
        prefix = "/call/load_grammar/"
        if MODE != "other" and self.path.startswith(prefix) and self.path[len(prefix):] in CALLS:
            value = CALLS.pop(self.path[len(prefix):])
            if MODE != "vuln" and value not in CHOICES:
                return self._send(200, "event: error\ndata: null\n\n", "text/event-stream")
            path = posixpath.normpath("/app/user_data/grammars/" + value).lstrip("/")
            data = json.dumps([FILES.get(path, "")])
            return self._send(200, "event: complete\ndata: %s\n\n" % data, "text/event-stream")
        self._404()

    def do_POST(self):
        body = self._body()
        if MODE == "other" or self.path != "/call/load_grammar":
            return self._404()
        event = os.urandom(16).hex()
        CALLS[event] = str(json.loads(body)["data"][0])
        self._send(200, json.dumps({"event_id": event}), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
