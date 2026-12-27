#!/usr/bin/env python3
"""Crew HRM mock (CVE-2024-43252).

The front page prints the plugin's AJAX nonce and admin-ajax.php answers getSingleJobView as 1.1.1 does (vuln,
serialized object rebuilt, wrong type) or as 1.1.2 does (patched, object refused, kept as a string).

MOCK_MODE  "subdir"   WordPress under /blog
           "nonce"    front page prints no nonce (only the readme can be used)
           "catchall" admin-ajax.php answers "Invalid request data!" to everything
           "other"    another plugin
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

VULN = os.environ.get("CREW_MODE", "patched") == "vuln"
MODE = os.environ.get("MOCK_MODE", "")
PREFIX = "/blog" if MODE == "subdir" else ""
NONCE = "0a1b2c3d4e"
ACTION = "_crewhrm_2026_01_01"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _reply(self, message):
        self._send(200, '{"success":false,"data":{"message":"%s"}}' % message, "application/json")

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == PREFIX + "/":
            data = ""
            if MODE not in ("nonce", "other"):
                data = '<script>window.CrewHRM = {"app_name":"crewhrm","nonce_action":"%s","nonce":"%s"};</script>' % (ACTION, NONCE)
            self._send(200, "<html><head>%s</head><body>site</body></html>" % data)
        elif path == PREFIX + "/wp-content/plugins/hr-management/readme.txt" and MODE != "other":
            tag = "1.1.1" if VULN else "1.1.2"
            self._send(200, "=== Job Manager and Recruitment Board - Crew HRM ===\nContributors: x\nStable tag: %s\n" % tag, "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1"))
        get = lambda k: form.get(k, [""])[0]
        if self.path != PREFIX + "/wp-admin/admin-ajax.php" or MODE == "other":
            return self._send(404, "Not found")
        if MODE == "catchall":
            return self._reply("Invalid request data!")
        if get("action") != "crewhrm_getSingleJobView":
            return self._send(400, "0")
        if get("nonce") != NONCE or get("nonce_action") != ACTION:
            return self._reply("Nonce verification failed!")
        if VULN and get("job_slug").startswith("O:"):
            return self._reply("Invalid request data!")
        self._reply("Job Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
