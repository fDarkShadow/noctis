#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# vuln: affected release, build log served
# hidden: affected release, readme blocked
# closed: affected release, build log removed
# patched: later release without the build files
# other: unrelated site
MODE = os.environ.get("TAILPRESS_MODE", "patched")


def readme():
    if MODE == "patched":
        v = "0.4.5"
    else:
        v = "0.4.4"
    return "=== TailPress – Tailwind for WordPress ===\nContributors: x\nStable tag: " + v + "\n\n== Description ==\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None, head=False):
        body = body.encode()
        self.send_response(code)
        for k, v in (headers or {"Content-Type": "text/plain"}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if not head:
            self.wfile.write(body)

    def do_HEAD(self):
        self.route(True)

    def do_GET(self):
        self.route(False)

    def route(self, head):
        path = self.path
        if MODE == "other":
            # unrelated site answering 200 everywhere, with another plugin's readme
            self._send(200, "=== Other Plugin ===\nStable tag: 0.0.1\n", head=head)
        elif path == "/wp-content/plugins/tailpress/README.txt" and MODE != "hidden":
            self._send(200, readme(), head=head)
        elif path == "/wp-content/plugins/tailpress/output.log" and MODE in ("vuln", "hidden"):
            self._send(200, "Running php-build composer\nPulling docker.pkg.github.com/greghunt/tailpress/php-actions_composer_tailpress:latest\n", head=head)
        else:
            self._send(404, "Not found", head=head)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
