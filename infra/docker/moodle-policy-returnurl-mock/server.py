#!/usr/bin/env python3
"""Moodle admin/tool/policy/viewall.php and its returnurl filter, modelled on 4.5.7 and 4.5.8."""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

# vuln | patched | other (not Moodle, echoes returnurl)
MODE = os.environ.get("MOODLE_MODE", "patched")
PREFIX = os.environ.get("MOODLE_PREFIX", "")
FILTERS = {
    "vuln": re.compile(r"javascript(?:.*/{2,})?:", re.I),
    "patched": re.compile(r"\bjavascript\b[\s\S]*?(?::|/)", re.I),
}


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

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != PREFIX + "/admin/tool/policy/viewall.php":
            return self._send(404, "Not found")
        value = parse_qs(url.query).get("returnurl", [""])[0]
        if MODE == "other":
            return self._send(200, '<a href="%s">back</a>\n' % html.escape(value))
        if FILTERS[MODE].search(value):
            value = ""
        link = '<a href="%s">Go back to previous page</a>\n' % html.escape(value) if value else ""
        self._send(200, '<title>Policies and agreements</title>\n%s<div id="policies_index"></div>\n' % link)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
