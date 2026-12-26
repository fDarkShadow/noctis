#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

# vuln: 6.43.2 without access key (trusts X-Gt-Viewer-Ip); keyed: 6.43.2 with a valid key; patched: 6.44;
# catchall: answers OK to every remote call
MODE = os.environ.get("CLEANTALK_MODE", "patched")
VERSION = {"vuln": "6.43.2", "keyed": "6.43.2", "patched": "6.44", "catchall": "6.44"}[MODE]

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        return {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode("utf-8", "replace")).items()}

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == "/wp-content/plugins/cleantalk-spam-protect/readme.txt":
            return self._send(200, "=== Spam protection, Honeypot, Anti-Spam by CleanTalk ===\nStable tag: %s\n" % VERSION,
                              "text/plain")
        if url.path == "/" and query.get("plugin_name") == ["apbct"] and query.get("test") == ["1"]:
            forged = (self.headers.get("X-Gt-Viewer-Ip") == "144.76.150.146" and self.headers.get("X-Gt-Clientip"))
            if MODE == "catchall" or (MODE == "vuln" and forged):
                return self._send(200, "OK")
            return self._send(200, "<html><body>Home</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
