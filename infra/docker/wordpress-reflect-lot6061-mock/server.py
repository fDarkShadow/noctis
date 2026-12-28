#!/usr/bin/env python3
"""Reflected XSS pages of three WordPress plugins (2025 CVEs): RDP inGroups+, LH Login Page, Responsivity.

LOT6061_PLUGIN picks the plugin: rdp, lh or responsivity. "echo" is an unrelated server that prints every
parameter back unescaped, which no feed may report. vuln mode prints the parameter raw, patched mode escapes it.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT6061_MODE", "patched") == "vuln"
PLUGIN = os.environ.get("LOT6061_PLUGIN", "")


def slashes(value):
    return value.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        out = (lambda v: v) if VULN else (lambda v: html.escape(v, quote=True))
        if PLUGIN == "rdp" and url.path == "/" and q.get("rdpingroupsaction") == "login" and "error" in q:
            self._send(200, out(q["error"]) + ": " + out(q.get("error_description", "")))
        elif PLUGIN == "lh" and (url.path == "/login-page/" or q.get("pagename") == "login-page"):
            # WordPress adds slashes to request values, then turns the trailing quote into an entity
            user = out(slashes(q.get("lh_login_page-user_login", "")))
            self._send(200, '<form name="lh_login_page-login_form" id="lh_login_page-login_form" action="">\n'
                       '<input type="text" id="lh_login_page-user_login" name="lh_login_page-user_login" '
                       'placeholder="your username" required="required"   value="' + user + '&#8220;></p></form>')
        elif PLUGIN == "responsivity" and url.path == "/wp-content/plugins/responsivity/viewer/index.php":
            width = out(q.get("device-custom[width]", ""))
            self._send(200, '<!DOCTYPE html><html><head><title>Responsivity</title></head><body>'
                       '<form id="optioner-form" action="" method="get"><input type="number" id="device-custom-width" '
                       'name="device-custom[width]" value="' + width + '" placeholder="width"></form></body></html>')
        elif PLUGIN == "echo":
            self._send(200, "<html><body>" + " ".join(q.values()) + "</body></html>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
