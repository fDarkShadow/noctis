#!/usr/bin/env python3
"""WordPress admin-ajax mock for CVE-2024-6626 (EleForms), CVE-2024-7390 (WP Testimonial Widget)
and CVE-2024-7447 (Funnelforms Free).

WPL_MODE      vuln | patched (patched: the action is unknown, like a fixed or absent plugin)
WPL_PRODUCT   eleforms | testimonial | funnelforms
WPL_PREFIX    optional directory WordPress lives under
WPL_CATCHALL  "1" answers every POST with 200 and an empty body
The vulnerable reply is only given to the write-free form of the request.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

VULN = os.environ.get("WPL_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("WPL_PRODUCT", "")
PREFIX = os.environ.get("WPL_PREFIX", "")
CATCHALL = os.environ.get("WPL_CATCHALL", "") == "1"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        data = body.encode()
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if CATCHALL:
            return self._send(200, "")
        if self.path != PREFIX + "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        form = parse_qs(raw, keep_blank_values=True)
        action = form.get("action", [""])[0]
        if VULN and PRODUCT == "eleforms" and action == "db_element_form_Export_pdf" and "id" not in form:
            path = "/var/www/html/wp-content/plugins/all-contact-form-integration-for-elementor/includes/assets/dbform.pdf"
            return self._send(200, "success", [("Content-Type", "text/csv;charset=UTF-8"),
                                               ("Content-Disposition", f'attachment;filename="{path}"')])
        if VULN and PRODUCT == "testimonial" and action == "update-testimonail-order" and form.get("order") == [""]:
            return self._send(200, "")
        if VULN and PRODUCT == "funnelforms" and action == "af2_handel_file_upload" and list(form) == ["action"]:
            return self._send(200, '{"success":false,"error":"Specified file failed upload test.","media_id":0}')
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
