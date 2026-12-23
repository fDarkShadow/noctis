#!/usr/bin/env python3
"""Development server using webpack-dev-middleware with a publicPath without trailing slash.

Answers copied from webpack-dev-middleware 7.4.5 (vuln) and 7.4.6 (patched).
WDM_MODE:    vuln | patched
WDM_PREFIX:  publicPath (default /assets)
WDM_VARIANT: "" | custom (publicPath /bundle, only known from the home page) |
             nginx (alias off-by-slash, not this product) | catchall (same manifest everywhere) |
             spa (home page answered for unknown paths)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

VULN = os.environ.get("WDM_MODE", "patched") == "vuln"
VARIANT = os.environ.get("WDM_VARIANT", "")
PREFIX = "/bundle" if VARIANT == "custom" else os.environ.get("WDM_PREFIX", "/assets")
MANIFEST = '{"name":"demo","private":true,"devDependencies":{"webpack":"^5.0.0","webpack-dev-middleware":"^7.4.5"}}'


class Handler(BaseHTTPRequestHandler):
    server_version = "nginx/1.24.0" if VARIANT == "nginx" else "BaseHTTP"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = unquote(self.path.split("?", 1)[0])
        if VARIANT == "catchall":
            return self._send(200, MANIFEST, "application/json")
        if path == "/":
            return self._send(200, '<html><script src="%s/main.js"></script></html>' % PREFIX)
        if not path.startswith(PREFIX):
            return self._send(404, "nf")
        rest = path[len(PREFIX):]
        if ".." in rest.split("/") and not VULN and VARIANT != "nginx":
            return self._send(403, "<pre>Forbidden</pre>")
        if rest.lstrip("/") == "main.js":
            return self._send(200, "console.log(1)", "text/javascript")
        if rest == "../package.json":
            return self._send(200, MANIFEST, "application/json; charset=utf-8")
        if VARIANT == "spa":
            return self._send(200, "<html>app</html>")
        return self._send(404, "nf")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
