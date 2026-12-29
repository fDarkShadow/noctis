#!/usr/bin/env python3
"""Banner Garden bg-plugin-ajax.php and readme, as used by the CVE-2025-0368 test.

MODE: "vuln" or "patched". BEHAVIOR: "noreflect" (probe answers 404, readme only), "other" (readme of another
plugin), "catchall" (every URL answers 200 and echoes the request and its body). PREFIX: site subdirectory.
"""
import base64
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

VULN = os.environ.get("BG_MODE") == "vuln"
BEHAVIOR = os.environ.get("BEHAVIOR", "")
PREFIX = os.environ.get("PREFIX", "")
BASE = PREFIX + "/wp-content/plugins/banner-garden/"
HEAD = "=== Some Other Plugin ===" if BEHAVIOR == "other" else "=== Banner Garden Plugin for Wordpress ==="
README = f"{HEAD}\nStable tag: {'0.1.3' if VULN else '0.1.4'}\n"


def probe(form):
    if form.get("type") != "pic":
        return ""
    picture = base64.b64decode(form.get("picture", "")).decode()
    if not VULN:
        picture = html.escape(picture)
    return (f'<div class="bg_input"><input type="text" id="adpicture" name="adpicture" value="{picture}" /></div>'
            '<input type="hidden" name="type" value="pic" />')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if BEHAVIOR == "catchall":
            self._send(200, f"<html><body>{self.path}</body></html>")
        elif self.path == BASE + "readme.txt":
            self._send(200, README, "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        if BEHAVIOR == "catchall":
            self._send(200, f"<html><body>{self.path} {body}</body></html>")
        elif self.path == BASE + "bg-plugin-ajax.php" and BEHAVIOR not in ("noreflect", "other"):
            self._send(200, probe({k: v[0] for k, v in parse_qs(body, keep_blank_values=True).items()}))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
