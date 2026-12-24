#!/usr/bin/env python3
"""WordPress with Push Notification for Post and BuddyPress (CVE-2024-6159). Modes: vuln, patched, slow."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote_plus

from mocklib import serve

MODE = os.environ.get("PNFPB_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/wp-content/plugins/push-notification-for-post-and-buddypress/readme.txt":
            version = "1.93" if MODE in ("vuln", "slow") else "1.94"
            self._send(200, f"=== Push Notification for Post and BuddyPress ===\nContributors: x\nStable tag: {version}\n", "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        form = dict(p.split("=", 1) for p in body.split("&") if "=" in p)
        if self.path != "/wp-admin/admin-ajax.php" or form.get("action") != "icpushcallback":
            self._send(400, "0")
            return
        delay = re.search(r"SLEEP\((\d+)\)", unquote_plus(form.get("onesignal_get_subscriptionoptions_id", "")))
        if MODE == "vuln" and delay:
            time.sleep(int(delay.group(1)))
        elif MODE == "slow":
            time.sleep(6)  # a slow server delays every request alike
        self._send(200, '""')


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
