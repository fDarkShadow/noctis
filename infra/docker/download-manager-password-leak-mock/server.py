#!/usr/bin/env python3
"""Download Manager mock for CVE-2024-32131 (package password returned to a wrong password).

DM_MODE      vuln (3.2.82, reply carries "op") or patched (3.2.83, no "op")
DM_LOCKED    "0": no package has a password, every probe answers "Invalid request!"
DM_VERSION   overrides the Stable tag of the readme
DM_MESSAGE   overrides the wrong-password text (the plugin translates it)
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("DM_MODE", "patched") == "vuln"
LOCKED = os.environ.get("DM_LOCKED", "1") == "1"
VERSION = os.environ.get("DM_VERSION", "3.2.82" if VULN else "3.2.83")
MESSAGE = os.environ.get("DM_MESSAGE", "Wrong Password!")
RSS = """<?xml version="1.0"?><rss version="2.0"><channel><title>lab</title>
<item><title>Open package</title><guid isPermaLink="false">http://lab.invalid/?post_type=wpdmpro&#038;p=4</guid></item>
<item><title>Locked package</title><guid isPermaLink="false">http://lab.invalid/?p=5</guid></item>
</channel></rss>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == "/wp-content/plugins/download-manager/readme.txt":
            self._send(200, f"=== Download Manager ===\nStable tag: {VERSION}\n")
        elif url.path == "/" and query.get("post_type") == ["wpdmpro"] and query.get("feed") == ["rss2"]:
            self._send(200, RSS, "application/rss+xml")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        url = urlsplit(self.path)
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode())
        if url.path != "/" or parse_qs(url.query).get("rest_route") != ["/wpdm/validate-password"]:
            return self._send(404, "Not found")
        if not (LOCKED and form.get("__wpdm_ID") == ["5"] and form.get("password")):
            reply = {"success": False, "message": "Invalid request!"}
        else:
            reply = {"success": False, "message": f"{MESSAGE} &nbsp; <span><i class='fas fa-redo'></i> </span>"}
            if VULN:
                reply["op"] = "NoctisLabPassword"
        self._send(200, json.dumps(reply, separators=(",", ":")), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
