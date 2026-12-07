#!/usr/bin/env python3
"""YOOtheme Pagekit mock — CVE-2014-8070 (/index.php/user/logout?redirect= open redirect).

PAGEKIT_MODE:
  vuln      logout redirects to any redirect value
  patched   logout only redirects to a local path (external value -> site root)
  catchall  vuln-style redirect on EVERY path with a redirect parameter (must stay clean)
  nobrand   redirects like vuln but the home page lacks the Pagekit footer (must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("PAGEKIT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        redirect = parse_qs(u.query).get("redirect", [""])[0]
        if u.path == "/index.php":
            footer = "" if MODE == "nobrand" else 'Powered by <a href="">Pagekit</a>'
            self._send(200, "<html><body><h1>Welcome</h1><div>%s</div></body></html>" % footer)
        elif MODE == "catchall" and redirect:
            self._send(302, "", headers={"Location": redirect})
        elif u.path == "/index.php/user/logout":
            if MODE in ("vuln", "nobrand"):
                target = redirect or "/"
            else:
                target = redirect if redirect.startswith("/") else "/"
            self._send(302, "", headers={"Location": target})
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
