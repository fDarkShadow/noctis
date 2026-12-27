#!/usr/bin/env python3
"""CVE-2024-2302: listed uploads folder that shows the Easy Digital Downloads debug log.

EDD_MODE: vuln (listing with the log, readme 3.2.9), patched (listing without it, readme 3.2.10),
catchall (listing with the log, every other path answers 200 too, no readme), listed_only (old readme, no listing).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("EDD_MODE", "patched")
LOG = "0123456789abcdef0123456789abcdef-edd-debug.log"
README = "/wp-content/plugins/easy-digital-downloads/readme.txt"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def page(self):
        if self.path == README and MODE != "catchall":
            version = "3.2.10" if MODE == "patched" else "3.2.9"
            title = "=== Easy Digital Downloads – Sell Digital Files & Subscriptions ==="
            return 200, f"{title}\nStable Tag: {version}\n", "text/plain"
        if self.path == "/wp-content/uploads/" and MODE != "listed_only":
            files = ["2024/"] + ([] if MODE == "patched" else [LOG])
            links = "".join(f'<a href="{name}">{name}</a>\n' for name in files)
            return 200, f"<html><head><title>Index of /wp-content/uploads</title></head><body>{links}</body></html>", "text/html"
        if self.path == "/wp-content/uploads/" + LOG and MODE in ("vuln", "catchall"):
            return 200, "NOCTIS mock log\n", "text/plain"
        if MODE == "catchall":
            return 200, "anything\n", "text/plain"
        return 404, "Not found", "text/plain"

    def do_HEAD(self):
        self.reply(False)

    def do_GET(self):
        self.reply(True)

    def reply(self, with_body):
        code, body, ct = self.page()
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if with_body:
            self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
