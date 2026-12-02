#!/usr/bin/env python3
"""Total.js Platform static-file handler mock — CVE-2019-8903.

Reproduces the static-file path of total.js 3.2.x (index.js F.$requestcontinue +
res.continue + F.onMapping), checked against the real npm packages 3.2.2 / 3.2.3:

* only paths with a static extension (json, js, html, css, txt, ...) reach the file handler;
* 3.2.2 (vuln) rejects a raw path containing "./" (404), then URL-decodes it and joins it to
  public/ — so "/%2e%2e/package.json" resolves to <app>/package.json, outside public/;
* 3.2.3 (patched) also rejects any raw path containing "%2e" with a text/plain 404.

TOTALJS_MODE    vuln | patched (default patched)
TOTALJS_PKG_DEP 1 (default) — the app's package.json declares total.js; 0 — it does not
                (framework installed globally), which forces the feed's settings.json fallback.
TOTALJS_CATCHALL 1 — not Total.js at all: a JSON API that answers every path with 200 + a
                JSON object, the false positive the NASL's `{"` match falls for; the feed's
                negative control must reject it.
"""
import json
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

VULN_MODE = os.environ.get("TOTALJS_MODE", "patched") == "vuln"
PKG_DEP = os.environ.get("TOTALJS_PKG_DEP", "1") == "1"
CATCHALL = os.environ.get("TOTALJS_CATCHALL", "0") == "1"

STATIC_EXT = {"json", "js", "css", "txt", "xml", "html", "htm", "md", "map", "svg", "ico", "png", "jpg"}

_pkg = {
    "name": "noctis-totaljs-app",
    "version": "1.0.0",
    "main": "index.js",
    "dependencies": {"total.js": "^3.2.2"} if PKG_DEP else {"nodemailer": "^6.0.0"},
}

# Files under the application root (/app). public/ is the only directory meant to be served.
FILES = {
    "/app/package.json": json.dumps(_pkg, indent=2) + "\n",
    "/app/index.js": "require('total.js').http('release');\n",
    "/app/databases/settings.json": '{"name":"Noctis CMS","smtp":"smtp.example.org","smtppassword":"NOCTIS_FAKE_SMTP_PASS","users":[{"login":"admin","password":"NOCTIS_FAKE_ADMIN_PASS"}]}\n',
    "/app/public/index.html": "<!DOCTYPE html><html><head><title>Total.js</title></head><body>Hello</body></html>\n",
    "/app/public/app.json": '{"app":"public"}\n',
}

NOT_FOUND_HTML = "<!DOCTYPE html><html><head><title>404: Not Found</title></head><body><b>404</b><div class=\"status\">Not Found</div></body></html>"

CTYPES = {"json": "application/json; charset=utf-8", "js": "text/javascript; charset=utf-8",
          "html": "text/html; charset=utf-8", "htm": "text/html; charset=utf-8"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _not_found_plain(self):
        # Total.js req.$total_status(404) — what the traversal guard returns.
        self._send(404, "404: Not Found")

    def _not_found(self):
        self._send(404, NOT_FOUND_HTML, "text/html; charset=utf-8")

    def do_GET(self):
        if CATCHALL:
            return self._send(200, '{"status":"ok","service":"api"}', "application/json; charset=utf-8")
        raw = self.path.split("?", 1)[0]
        if raw == "/":
            raw = "/index.html"
        last = raw.rsplit("/", 1)[-1]
        ext = last.rsplit(".", 1)[-1].lower() if "." in last else ""
        if ext not in STATIC_EXT:
            return self._not_found()

        # Traversal guard on the RAW path (3.2.2), plus "%2e" in the patched 3.2.3.
        if "./" in raw:
            return self._not_found_plain()
        if not VULN_MODE and "%2e" in raw.lower():
            return self._not_found_plain()

        # F.onMapping → $decodeURIComponent → U.combine(public/, path) → normalize.
        target = posixpath.normpath("/app/public/" + unquote(raw).lstrip("/"))
        body = FILES.get(target)
        if body is None:
            return self._not_found()
        self._send(200, body, CTYPES.get(ext, "text/plain; charset=utf-8"))

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
