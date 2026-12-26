#!/usr/bin/env python3
"""Kognetiks Chatbot (CVE-2024-4560). KOG_MODE: vuln (1.9.9), patched (2.0.0), oldname (1.7.5, before the upload action), other."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("KOG_MODE", "patched")
README = "/wp-content/plugins/chatbot-chatgpt/readme.txt"
PAGES = {
    "vuln": ("Kognetiks Chatbot for WordPress", "1.9.9"),
    "patched": ("Kognetiks Chatbot for WordPress", "2.0.0"),
    "oldname": ("Chatbot ChatGPT for WordPress", "1.7.5"),
    "other": ("Some Other Chatbot", "1.0.0"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == README:
            title, ver = PAGES[MODE]
            who = "Someone" if MODE == "other" else "Kognetiks"
            return self._send(200, f"=== {title} ===\nContributors: {who}\nStable tag: {ver}\n", "text/plain")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
