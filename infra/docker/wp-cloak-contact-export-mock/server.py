#!/usr/bin/env python3
"""WordPress mock for Cloak Front End Email (CVE-2025-26968) and Multi-language Responsive
Contact Form (CVE-2025-29000).

MOCK_MODE: vuln / patched.
CLOAK_VARIANT: subdir (site under /wordpress, token on the home page), no_token (no page prints a
token), old_markup (1.6 underscore class), inactive (script served, action not registered), stale_js (patched PHP behind a cached old script), other (plugin absent).
RCF_VARIANT: subdir, no_export (export script gone), forbidden (include/ denied), other (another plugin).
Nothing is stored or removed: the removal action only answers.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
CLOAK = os.environ.get("CLOAK_VARIANT", "")
RCF = os.environ.get("RCF_VARIANT", "")
PREFIX = "/wordpress" if "subdir" in (CLOAK, RCF) else ""
NONCE = "0a1b2c3d4e"
CLOAK_DIR = PREFIX + "/wp-content/plugins/cloak-front-end-email"
RCF_DIR = PREFIX + "/wp-content/plugins/responsive-contact-form"
CSS = "secure_cloak" if CLOAK == "old_markup" else "secure-cloak"
SHORTCODE = '<input type="hidden" name="%s" class="%s" value="%s">' % (CSS, CSS, NONCE)


def script():
    field = "nouce" if VULN or CLOAK == "stale_js" else "nonce"
    return ("//Check for Phantomjs\njQuery('.cfe-jsemail-cfe-dashboard');\n"
            'jQuery.ajax({data: {action: "cfe_get_all_emails", %s:  jQuery(\'.secure-cloak\').val()}});\n' % field)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        route = parse_qs(url.query).get("rest_route", [""])[0]
        if CLOAK != "other":
            if url.path == CLOAK_DIR + "/cloakfrontendemail.js":
                return self._send(200, script(), "application/javascript")
            if url.path == PREFIX + "/" and route:
                if route == "/wp/v2/pages" and CLOAK != "no_token":
                    return self._send(200, json.dumps([{"content": {"rendered": SHORTCODE}}]), "application/json")
                return self._send(200, "[]", "application/json")
        if url.path == PREFIX + "/":
            token = SHORTCODE if CLOAK == "subdir" else ""
            return self._send(200, "<html><body>Home%s</body></html>" % token)
        if url.path == RCF_DIR + "/readme.txt":
            title = "Some Other Plugin" if RCF == "other" else "Multi-language Responsive Contact Form"
            version = "2.8" if VULN or RCF in ("other", "forbidden") else "2.9"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (title, version), "text/plain")
        return self._send(404, "Not found")

    def do_POST(self):
        path = urlsplit(self.path).path
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("latin-1")
        form = {k: v[0] for k, v in parse_qs(raw).items()}
        if CLOAK == "inactive" and path == PREFIX + "/wp-admin/admin-ajax.php":
            return self._send(400, "0")
        if CLOAK != "other" and path == PREFIX + "/wp-admin/admin-ajax.php" and form.get("action") == "cfe_remove_email":
            if not VULN:
                return self._send(200, "User Permission Denied")
            if form.get("nouce") != NONCE:
                return self._send(200, "Permission Denied")
            return self._send(200, form.get("option_name", ""))
        if CLOAK != "other" and path == PREFIX + "/wp-admin/admin-ajax.php" and form.get("action") == "cfe_get_all_emails":
            return self._send(200, "Permission Denied")
        if path == RCF_DIR + "/include/userlist_export.php" and RCF != "other":
            if RCF == "forbidden":
                return self._send(403, "Forbidden")
            if RCF == "no_export":
                return self._send(404, "Not found")
            if not VULN:
                return self._send(200, "<html><body>Log in</body></html>")
            return self._send(200, ' \n\t\t<table border="1" cellspacing="1" cellpadding="0">\n\t\t\t<tr><th colspan="4">List Of Users Contacted Site</th></tr></table>',
                              "application/vnd.ms-excel", [("Content-disposition", "filename=User-list2026-01-01 1-00.xls")])
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
