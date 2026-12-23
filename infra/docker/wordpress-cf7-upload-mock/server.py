#!/usr/bin/env python3
"""WordPress with Contact Form 7 and one public form holding a required text field and a file field.

CF7_MODE    vuln (6.2.3: a file name with an invalid UTF-8 byte skips the type check) | patched (6.2.4)
CF7_VERSION version announced by readme.txt and the form (default 6.2.3 / 6.2.4)
CF7_FORM    "file" (default) | "nofile" (form without a file field) | "norequired" (only a file field)
            | "unenforced" (the page marks a field as required, the server does not check it)
CF7_WHERE   "rest" (default: form found by the REST page search) | "contact" (REST blocked, form on /contact/)
CF7_PREFIX  directory WordPress lives under (default "")
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("CF7_MODE", "patched") == "vuln"
VERSION = os.environ.get("CF7_VERSION", "6.2.3" if VULN else "6.2.4")
FORM = os.environ.get("CF7_FORM", "file")
PREFIX = os.environ.get("CF7_PREFIX", "")
WHERE = os.environ.get("CF7_WHERE", "rest")
FORM_ID = "42"


def form_html():
    text = ('<input class="wpcf7-form-control wpcf7-text wpcf7-validates-as-required" aria-required="true" '
            'type="text" name="your-name" />')
    file = '<input class="wpcf7-form-control wpcf7-file" accept="image/*" type="file" name="your-file" />'
    fields = {"file": text + file, "nofile": text, "norequired": file, "unenforced": text + file}[FORM]
    return ('\n<div class="wpcf7" id="wpcf7-f42-o1">\n<form action="/contact/" method="post" class="wpcf7-form init" '
            'enctype="multipart/form-data">\n<input type="hidden" name="_wpcf7" value="%s" />\n%s\n</form></div>\n'
            % (FORM_ID, fields))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _route(self):
        parts = urlsplit(self.path)
        if not parts.path.startswith(PREFIX):
            return None, {}
        return parts.path[len(PREFIX):], parse_qs(parts.query)

    def do_GET(self):
        path, query = self._route()
        if path == "/wp-content/plugins/contact-form-7/readme.txt":
            self._send(200, "=== Contact Form 7 ===\nContributors: takayukister\nStable tag: %s\n" % VERSION,
                       "text/plain")
        elif path == "/" and query.get("rest_route") == ["/wp/v2/pages"] and WHERE == "rest":
            body = json.dumps([{"content": {"rendered": form_html()}}]).replace("/", "\\/")
            self._send(200, body, "application/json")
        elif path == "/contact/" and WHERE == "contact":
            self._send(200, "<html><body>" + form_html() + "</body></html>")
        elif path == "/":
            self._send(200, "<html><body>Welcome</body></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        path, query = self._route()
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        route = "/contact-form-7/v1/contact-forms/%s/feedback" % FORM_ID
        if path != "/" or query.get("rest_route") != [route]:
            self._send(404, "Not found")
            return
        invalid = []
        m = re.search(rb'name="your-file"; filename="([^"]*)"', body)
        if m and FORM != "nofile":
            name = m.group(1)
            allowed = name.rsplit(b".", 1)[-1] in (b"png", b"jpg", b"gif")
            if VULN:
                try:
                    name.decode("utf-8")
                except UnicodeDecodeError:
                    allowed = True
            if not allowed:
                invalid.append({"field": "your-file", "message": "You are not allowed to upload files of this type."})
        if FORM not in ("norequired", "unenforced"):
            invalid.append({"field": "your-name", "message": "Please fill out this field."})
        status = "validation_failed" if invalid else "mail_sent"
        self._send(200, json.dumps({"contact_form_id": 42, "status": status, "invalid_fields": invalid},
                                   separators=(",", ":")), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
