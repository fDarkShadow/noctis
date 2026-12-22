#!/usr/bin/env python3
"""WeKnora web UI mock: the SPA shell and the bundle strings the version tests read."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# 0.2.4, 0.2.9, 0.2.10, 0.2.12 or "other" (an unrelated single-page application)
VERSION = os.environ.get("WEKNORA_VERSION", "0.2.12")
PARTS = tuple(int(p) for p in VERSION.split(".")) if VERSION != "other" else ()
TITLE = "WeKnora" if PARTS else "Dashboard"


def entry():
    js = 'const i18n={mcpServiceDialog:{name:"Name"}'
    if PARTS >= (0, 2, 5):
        js += ',input:{placeholderWithContext:"Enter your question"}'
    if PARTS >= (0, 2, 12):
        js += ',agent:{retrieveKBOnlyWhenMentioned:"Retrieve Only When Mentioned"}'
    return js + '};const deps=["assets/Settings-Mk3x_Q.js"];'


def settings():
    if PARTS >= (0, 2, 10):
        return 'const rules={name:[{required:!0}],url:[{required:!0}]};'
    return 'const rules={"stdio_config.command":[{required:!0}]};'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, body, ct):
        body = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/assets/index-Ab1-cd_2.js":
            self._send(entry(), "application/javascript")
        elif self.path == "/assets/Settings-Mk3x_Q.js":
            self._send(settings(), "application/javascript")
        else:  # SPA fallback, as nginx try_files does
            self._send('<!DOCTYPE html><html><head><title>%s</title>'
                       '<script type="module" crossorigin src="/assets/index-Ab1-cd_2.js"></script>'
                       '</head><body><div id="app"></div></body></html>' % TITLE, "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
