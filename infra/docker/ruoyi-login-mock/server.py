#!/usr/bin/env python3
# Mock of the RuoYi login page. MODE: vuln (4.8.2) | patched (4.8.3, outside the advisory's range) | other (another application with ?v= assets).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("RUOYI_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", headers=None):
        body = body.encode()
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        if MODE == "other":
            return self._send(200, '<html><script src="/static/js/app.js?v=4.8.2"></script></html>')
        if url.path != "/login":
            return self._send(404, "Not found")
        v = "4.8.2" if MODE == "vuln" else "4.8.3"
        self._send(200, '<html><link href="/ruoyi/css/ry-ui.css?v=%s" rel="stylesheet"/>'
                        '<script src="/ruoyi/js/ry-ui.js?v=%s"></script></html>' % (v, v))


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443
