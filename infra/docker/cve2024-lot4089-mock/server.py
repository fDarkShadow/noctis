#!/usr/bin/env python3
"""Mock for noctis CVE 2024 lot 4089 (Login with phone number, Bit File Manager, ClickHouse, FreeBSD sshd,
Jupiter X Core)."""
import os
import socketserver
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT4089_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT4089_PRODUCT", "")
VARIANT = os.environ.get("LOT4089_VARIANT", "")  # other, old, handler_off, catchall, libs, asset

# product -> (plugin slug, readme title, contributor, vulnerable version, fixed version)
WP = {
    "lwp": ("login-with-phone-number", "Login with phone number", "idehweb, glboy", "1.7.34", "1.7.35"),
    "bfm": ("file-manager", "Bit File Manager", "bitpressadmin", "6.5.5", "6.5.6"),
    "jupiterx": ("jupiterx-core", "Jupiter X Core", "artbees", "4.7.5", "4.7.8"),
}
CSS = "/wp-content/plugins/jupiterx-core/includes/extensions/raven/assets/css/frontend.min.css"
LIB = "/wp-content/plugins/jupiterx-core/lib/assets/dist/css/swiper.min.css"
ERROR_PAGE = '<!DOCTYPE html><html><body id="error-page"><div class="wp-die-message">No user found.</div></body></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if PRODUCT == "clickhouse":
            self.clickhouse(url)
        elif PRODUCT in WP:
            self.wordpress(url)
        else:
            self._send(404, "Not found")

    def clickhouse(self, url):
        user = parse_qs(url.query).get("user", ["default"])[0]
        version = "24.4.1.2088" if VULN else "24.4.2.141"
        build = "altinity build" if VARIANT == "other" else "official build"
        self._send(403, "Code: 516. DB::Exception: %s: Authentication failed: password is incorrect, or there is no "
                   "user with such name. (AUTHENTICATION_FAILED) (version %s (%s))\n" % (user, version, build),
                   headers=[("X-ClickHouse-Exception-Code", "516")])

    def wordpress(self, url):
        slug, title, author, vuln, fixed = WP[PRODUCT]
        version = vuln if VULN else fixed
        if VARIANT == "other":
            slug, title, author = "other-plugin", "Other Plugin", "somebody"
        if VARIANT == "old":
            version = "5.9"
        if VARIANT == "catchall":
            self._send(500, ERROR_PAGE, "text/html")
            return
        if PRODUCT == "jupiterx" and "jupiterx-facebook-social-login" in parse_qs(url.query):
            if VULN and VARIANT not in ("handler_off", "libs", "other", "asset"):
                self._send(500, ERROR_PAGE, "text/html")
                return
        if url.path == "/wp-content/plugins/%s/readme.txt" % slug and VARIANT not in ("libs", "asset"):
            self._send(200, "=== %s ===\nContributors: %s\nStable tag: %s\n" % (title, author, version))
        elif url.path == "/":
            links = [LIB + "?ver=4.5.0"]
            if VARIANT == "asset":
                links.append(CSS + "?ver=" + version)
            self._send(200, "<html><head>%s</head><body>WordPress</body></html>"
                       % "".join('<link rel="stylesheet" href="%s" />' % x for x in links), "text/html")
        else:
            self._send(404, "Not found")


class Ssh(socketserver.StreamRequestHandler):
    def handle(self):
        if VARIANT == "other":
            banner = "SSH-2.0-OpenSSH_9.6 FreeBSD-openssh-portable-9.6.p1_1,1"
        else:
            banner = "SSH-2.0-OpenSSH_9.7 FreeBSD-%s" % ("20240318" if VULN else "20240806")
        self.wfile.write((banner + "\r\n").encode())
        self.wfile.flush()
        self.connection.settimeout(5)
        try:
            self.rfile.readline(255)
        except OSError:
            pass


if __name__ == "__main__":
    if PRODUCT == "freebsd":
        socketserver.ThreadingTCPServer.allow_reuse_address = True
        ssh = socketserver.ThreadingTCPServer(("0.0.0.0", int(os.environ.get("SSH_PORT", "22"))), Ssh)
        threading.Thread(target=ssh.serve_forever, daemon=True).start()
    serve(Handler, HTTPServer)
