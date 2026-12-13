#!/usr/bin/env python3
"""YOOtheme Pagekit mock — CVE-2014-8069 (reflected XSS: PATH_INFO of index.php and Referer on /index.php/user).

PAGEKIT_MODE:
  vuln     reflects the decoded PATH_INFO and the Referer header raw
  patched  reflects both HTML-escaped
  always   echo server: reflects raw on every path, no Pagekit footer (must stay clean)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote

from mocklib import serve

MODE = os.environ.get("PAGEKIT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _reflect(self, s):
        return s if MODE in ("vuln", "always") else html.escape(s)

    def do_GET(self):
        u = urlsplit(self.path)
        footer = "" if MODE == "always" else 'Powered by <a href="">Pagekit</a>'
        if u.path in ("/index.php", "/index.php/"):
            self._send(200, "<html><body><h1>Welcome</h1><div>%s</div></body></html>" % footer)
        elif u.path == "/index.php/user":
            ref = self.headers.get("Referer", "")
            self._send(200, '<html><body><a href="%s">back</a><div>%s</div></body></html>'
                       % (self._reflect(ref), footer))
        elif u.path.startswith("/index.php/") or MODE == "always":
            info = unquote(u.path[len("/index.php/"):]) if u.path.startswith("/index.php/") else unquote(u.path)
            self._send(404, "<html><body><h1>Not Found</h1><p>Route %s not found</p></body></html>"
                       % self._reflect(info))
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
