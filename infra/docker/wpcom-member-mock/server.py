#!/usr/bin/env python3
"""Mock of WordPress with WPCOM Member for noctis."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WPCOM_MODE", "patched")  # vuln, vuln_github, vuln_google, vuln_nosocial, vuln_state, vuln_crash, patched, other


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        q = parse_qs(url.query)
        if url.path == "/wp-content/plugins/wpcom-member/readme.txt":
            if MODE == "other":
                self._send(404, "Not found")
                return
            version = os.environ.get("WPCOM_VERSION") or ("1.8.6" if MODE == "patched" else "1.7.27")
            self._send(200, "=== WPCOM Member ===\nContributors: whyun\nStable tag: %s\n" % version)
            return
        github = q.get("type") == ["github"]
        if url.path == "/" and q.get("action") == ["callback"] and MODE != "vuln_nosocial" \
                and not (MODE == "vuln_google" and github) \
                and not (MODE == "vuln_github" and not github):
            if MODE == "vuln_crash":
                # a crashing site: a WordPress error page that is not the plugin's
                self.die("<p>There has been a critical error on this website.</p>")
            elif MODE in ("patched", "vuln_state"):
                self.die("<h3>错误：</h3>State校验失败，请重试！")
            else:
                self.die('{"error":"bad_verification_code","error_description":"The code passed is incorrect or expired."}')
            return
        self._send(200, "<html><body>Just another WordPress site</body></html>", "text/html")

    def die(self, message):
        self._send(500, '<html><body id="error-page">\n\t<div class="wp-die-message">%s</div></body></html>' % message,
                   "text/html; charset=utf-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
