#!/usr/bin/env python3
"""WordPress mock for the Radio Player, Upload Fields, Google Drive, Contact Form Widget and FundEngine checks."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

APP = os.environ.get("WP_APP", "other")
VULN = os.environ.get("WP_MODE", "patched") == "vuln"
# catchall | inactive | quiet (blocked action) | noexport | norange | counted (2.0.6-2.0.72 shape) | old (1.2 shape)
CASE = os.environ.get("WP_CASE", "")

# app: (plugin slug, readme title, last affected release, fixed release)
APPS = {
    "radio": ("radio-player", "Radio Player - Live Shoutcast Player", "2.0.73", "2.0.74"),
    "upload": ("upload-fields-for-wpforms", "Upload Fields for WPForms - Drag and Drop", "1.0.2", "1.0.3"),
    "igd": ("integrate-google-drive", "Integrate Google Drive - Browse, Upload", "1.3.93", "1.3.94"),
    "contact": ("new-contact-form-widget", "Contact Form Widget - Contact Query", "1.3.9", "1.4.0"),
    "fund": ("wp-fundraising-donation", "FundEngine - Donation and Crowdfunding Platform", "1.6.4", "1.7.0"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, code, body):
        return self._send(code, body, "application/json")

    def _ajax(self, action):
        if CASE != "inactive":
            if APP == "radio" and action == "rp_get_players" and VULN:
                total = '"3"' if CASE == "counted" else "0"
                return self._json(200, '{"success":true,"data":{"players":[],"total":%s}}' % total)
            if APP == "upload" and action == "upwpforms_get_files" and VULN:
                return self._json(200, '{"success":false,"data":"No active account found"}')
            if CASE == "quiet":
                return self._send(200, "<html><body>Blocked by firewall</body></html>", "text/html")
            if APP == "igd" and action == "igd_get_files" and VULN:
                if CASE == "old":
                    return self._json(200, '{"success":false,"data":"No active account found"}')
                return self._send(403, "-1")
        return self._send(400, "0")

    def _route(self):
        length = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        if CASE == "catchall":
            return self._send(200, "<html><body>Welcome</body></html>", "text/html")
        if APP not in APPS:
            return self._send(404, "Not found")
        slug, title, last, fixed = APPS[APP]
        if self.path == f"/wp-content/plugins/{slug}/readme.txt":
            return self._send(200, f"=== {title} ===\nStable tag: {last if VULN else fixed}\n\n== Description ==\n")
        if self.command == "POST" and self.path == "/wp-admin/admin-ajax.php":
            return self._ajax(parse_qs(data).get("action", [""])[0])
        if APP == "contact" and self.path == "/wp-content/uploads/all-users-list.csv" and VULN and CASE != "noexport":
            body = "#, Name, Email \n" + ("1, x, x@example.invalid \n" * 200 if CASE == "norange" else "")
            return self._send(200, body, "text/csv")
        if APP == "fund" and self.path == "/?rest_route=/xs-donate-form/donate-active/0/":
            if CASE == "inactive":
                return self._json(404, '{"code":"rest_no_route","data":{"status":404}}')
            if VULN:
                return self._json(200, '{"success":[],"error":[]}')
            return self._json(200, '{"success":false,"error":"Access Denied"}')
        return self._send(404, "Not found")

    do_GET = do_HEAD = do_POST = _route


if __name__ == "__main__":
    serve(Handler, HTTPServer)
