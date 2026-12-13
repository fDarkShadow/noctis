#!/usr/bin/env python3
"""WebCollab help_language.php item header injection mock (CVE-2013-2652).

WEBCOLLAB_MODE: vuln (item decoded and written into a response header) | patched (CR/LF stripped)
| echo (honeypot: any path answers 200 with every decoded query value in the body, and
  writes the decoded item into a header after decoding it twice)
WEBCOLLAB_BASE: base path, default "" (web root)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("WEBCOLLAB_MODE", "patched")
BASE = os.environ.get("WEBCOLLAB_BASE", "").rstrip("/")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra or []:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        item = params.get("item", "")
        if MODE == "echo":
            # decodes twice and echoes into the body only
            self._send(200, "<html><title>WebCollab</title><body>>WebCollab< %s</body></html>"
                       % unquote(" ".join(params.values())))
            return
        if parts.path == BASE + "/index.php":
            self._send(200, "<html><head><title>WebCollab</title></head><body><h1>>WebCollab<</h1></body></html>")
        elif parts.path == BASE + "/help/help_language.php":
            if MODE != "vuln":
                item = item.replace("\r", "").replace("\n", "")
            self._send(200, "<html><body>help</body></html>", [("Content-Language", item)])
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
