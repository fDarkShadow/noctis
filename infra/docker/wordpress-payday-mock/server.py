#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# vuln: affected release, log open
# hidden: affected release, readme blocked
# closed: affected release, /?download_log=1 answered by the site
# patched: fixed release
# other: unrelated site
MODE = os.environ.get("PAYDAY_MODE", "patched")


def readme():
    if MODE == "patched":
        v = "3.3.19"
    else:
        v = "3.3.18"
    return "=== Payday ===\nContributors: x\nStable tag: " + v + "\n\n== Description ==\n"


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
        elif path == "/wp-content/plugins/payday/README.txt" and MODE != "hidden":
            self._send(200, readme(), head=head)
        elif path == "/?download_log=1" and MODE in ("vuln", "hidden"):
            self._send(200, "[info] test entry\n", {
                "Content-Type": "text/plain",
                "Content-Disposition": 'attachment; filename="payday-log.txt"'}, head=head)
        elif path.startswith("/?") or path == "/":
            self._send(200, "<html><title>Home</title></html>", head=head)
        else:
            self._send(404, "Not found", head=head)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
