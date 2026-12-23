#!/usr/bin/env python3
"""WordPress mock for My Sticky Bar (CVE-2026-3657) and Simply Schedule Appointments (CVE-2026-3045).
LOT300_MODE: vuln / patched / noconfig (vulnerable versions, no welcome bar and no booking embed) / backport (old
readme, fixed settings route) / old (My Sticky Bar before the contact form existed) / other (no WordPress plugin)."""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT300_MODE", "patched")
VERSIONS = {
    "mystickymenu": ("myStickymenu", "2.8.7" if MODE == "patched" else "2.5.9" if MODE == "old" else "2.8.6"),
    "simply-schedule-appointments": ("Simply Schedule Appointments",
                                     "1.6.10.0" if MODE == "patched" else "1.6.9.29"),
}
NONCE = "0123456789"


class Server(ThreadingMixIn, HTTPServer):
    daemon_threads = True


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        route = dict(parse_qsl(url.query)).get("rest_route", "")
        m = re.match(r"^/wp-content/plugins/([a-z-]+)/readme\.txt$", url.path)
        if MODE == "other":
            self.send(404, "Not found")
        elif m and m.group(1) in VERSIONS:
            title, version = VERSIONS[m.group(1)]
            self.send(200, "=== %s ===\nStable tag: %s\n" % (title, version), "text/plain")
        elif route == "/ssa/v1/embed-inner" and MODE != "noconfig":
            self.send(200, '<script>var ssa={"nonce":"abcdefabcd","public_nonce":"%s"};</script>' % NONCE)
        elif route == "/ssa/v1/settings/global":
            if self.headers.get("X-PUBLIC-Nonce") != NONCE or not self.headers.get("X-WP-Nonce"):
                self.send(401, '{"code":"rest_forbidden"}', "application/json")
                return
            data = {"date_format": "F j, Y", "company_name": "noctis"}
            if MODE == "vuln":
                data["admin_email"] = "owner@example.test"
            self.send(200, json.dumps({"response_code": 200, "error": "", "data": data}, separators=(",", ":")),
                      "application/json")
        else:
            self.send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        fields = parse_qsl(body, keep_blank_values=True)
        if MODE == "other" or urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            self.send(404, "Not found")
            return
        if dict(fields).get("action") != "stickymenu_contact_lead_form":
            self.send(400, "0")
            return
        if MODE == "vuln":
            for name, _ in fields:
                m = re.search(r"SLEEP\((\d)\)", name)
                if m:
                    time.sleep(int(m.group(1)))
        self.send(200, "")


if __name__ == "__main__":
    serve(Handler, Server)
