#!/usr/bin/env python3
# WordPress with the Canto plugin (CVE-2024-4936): includes/lib/sizes.php and readme.
# CANTO_MODE: vuln (3.0.7) or patched (3.0.9, ignores abspath).
# CANTO_VARIANT: errors = PHP errors displayed; noscript = sizes.php blocked; broken = every abspath answers 500.
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

class Base(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, body, content_type="text/html", headers=()):
        data = body.encode()
        self.send_response(code)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

MODE = os.environ.get("CANTO_MODE", "patched")
VARIANT = os.environ.get("CANTO_VARIANT", "")
VERSION = "3.0.7" if MODE == "vuln" else "3.0.9"
SIZES = "/wp-content/plugins/canto/includes/lib/sizes.php"

class Handler(Base):
    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/wp-content/plugins/canto/readme.txt":
            return self.reply(200, f"=== Canto ===\nStable tag: {VERSION}\n", "text/plain")
        if url.path == SIZES and VARIANT != "noscript":
            abspath = parse_qs(url.query).get("abspath", [""])[0]
            if VARIANT == "broken":
                return self.reply(500, "")
            if MODE == "vuln" and abspath != "../../../../../":
                if VARIANT == "errors":
                    return self.reply(200, "<br />\n<b>Warning</b>:  include_once(" + abspath +
                                      "wp-admin/admin.php): Failed to open stream\n")
                return self.reply(500, "")
            host = self.headers.get("Host", "localhost")
            back = f"http%3A%2F%2F{host}%2Fwp-content%2Fplugins%2Fcanto%2Fincludes%2Flib%2Fsizes.php"
            return self.reply(302, "", headers=[("Location", f"http://{host}/wp-login.php?redirect_to={back}&reauth=1")])
        self.reply(404, "Not found")

if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
