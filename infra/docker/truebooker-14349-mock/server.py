#!/usr/bin/env python3
"""TrueBooker mock for CVE-2026-14349 (replies copied from real 1.2.3 and 1.2.4).

TB_MODE: vuln (1.2.3, anonymous profile update accepted), patched (1.2.4, 403 Unauthorized),
custom (affected readme, the form is refused with field errors, so only the version is left),
other (another plugin).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("TB_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        return {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode("latin-1")).items()}

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/":
            self._send(200, '<html><script id="truebooker_front-js-extra">\nvar ajax_object = '
                            '{"ajax_url":"/wp-admin/admin-ajax.php","nonce":"0123456789"};\n</script></html>')
        elif path == "/wp-content/plugins/truebooker-appointment-booking/readme.txt":
            title = "Another Booking" if MODE == "other" else "TrueBooker - Appointment Booking and Scheduler System"
            version = "1.2.4" if MODE == "patched" else "1.2.3"
            self._send(200, "=== " + title + " ===\nStable tag: " + version + "\n", "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        form = self._form()
        if (urlsplit(self.path).path != "/wp-admin/admin-ajax.php" or form.get("action") != "add_front_user"
                or MODE == "other"
                or form.get("user_id") != "-1" or form.get("wp_user_id") != "0"):
            self._send(400, "0")
        elif form.get("security") != "0123456789":
            self._send(403, "-1")
        elif MODE == "patched":
            self._send(403, '{"success":false,"data":{"message":"Unauthorized"}}', "application/json")
        elif MODE == "custom":
            self._send(200, '{"error_message":{"state-error-front":"Please select state"}}')
        else:
            self._send(200, '{"error_message":[],"truebooker_user_id":"-1","truebooker_wp_user_id":"0",'
                            '"success":"User update successfull","alreadyuesrlogin":1,"userdbencode":"MA=="}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
