#!/usr/bin/env python3
"""WordPress admin-ajax mock for CVE-2025-49956 (Fade Slider) and CVE-2025-49957 (Email Attachment by Order Status).

MOCK_APP picks the plugin ("fade-slider" or "email-attach"). MODE=vuln prints the request value raw (quotes backslashed, as
WordPress does), MODE=patched refuses the visitor as the fixed releases do. MOCK_APP=echo is another site that repeats values.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("MODE") == "vuln"
APP = os.environ.get("MOCK_APP", "echo")


def magic_quotes(value):
    return value.replace("\\", "\\\\").replace('"', '\\"')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _ajax(self, params):
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        first = {k: v[0] for k, v in params.items()}
        if APP == "echo":
            return self._send(200, " ".join(magic_quotes(v) for v in first.values()))
        action = first.get("action")
        if APP == "fade-slider" and self.command == "POST" and action == "fadeslider_ajax" and first.get("mode") == "edit_slide":
            if not VULN:
                return self._send(200, "Error: You must be logged in to perform this action")
            return self._send(200, '<div class="slide-thum fade-slide-image "><span class="edit_slide"></span>\n'
                                   '<input type="hidden" name="attachment_id[]" id="storable-id" value="%s">\n</div>'
                              % magic_quotes(first.get("attachment_id", "")))
        if APP == "email-attach" and action == "wot_get_product_type" and first.get("product_ption") == "single_product":
            if not VULN:
                return self._send(403, "-1")
            return self._send(200, '<select name="theme_options[wot_woo_email_attach][%s][wot_ea_product_lists]" '
                                   'class="wot_ea_product_lists"></select>' % magic_quotes(first.get("a_count", "")))
        return self._send(400, "0")

    def do_GET(self):
        self._ajax(parse_qs(urlsplit(self.path).query))

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._ajax(parse_qs(self.rfile.read(length).decode("utf-8", "replace")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
