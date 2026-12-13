#!/usr/bin/env python3
import os
from html import escape
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ANIMA_MODE", "patched")  # vuln | patched | echo (vuln image, reflects every parameter)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path in ("/", "/index.php"):
            q = parse_qs(u.query, keep_blank_values=True)
            if MODE == "echo":
                shown = " ".join(v for vs in q.values() for v in vs)
            else:
                shown = q.get("id", ["Gallery"])[0]
                if MODE != "vuln":
                    shown = escape(shown)
            self._send(200, '<html><head><title>%s</title></head><body>'
                            '<div class="footer">Powered By <a href="http://anima.example/">Anima Gallery</a></div>'
                            '</body></html>' % shown)
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
