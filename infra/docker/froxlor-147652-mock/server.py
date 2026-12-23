#!/usr/bin/env python3
"""Froxlor installer page. FROXLOR_MODE: vuln | vuln_root | patched | installed | other"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("FROXLOR_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        root = "" if MODE == "vuln_root" else "/froxlor"
        if path != root + "/install/install.php":
            return self._send(404, "Not found")
        if MODE == "installed":
            return self._send(302, "", headers=[("Location", "../")])
        js = "app-2a9y3UKK.js" if MODE == "patched" else "app-BZTALoQf.js"
        alt = "Other Panel" if MODE == "other" else "froxlor Server Management Panel"
        self._send(200, '<html><head><script src="../templates/Froxlor/build/assets/%s" type="module"></script>'
                        '<title>froxlor</title></head><body><img alt="%s"></body></html>' % (js, alt))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
