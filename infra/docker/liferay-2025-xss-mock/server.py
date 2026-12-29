#!/usr/bin/env python3
"""Liferay mock for the 2025 cross-site scripting tests (shapes from the official 7.4.3.125 / 129 images)."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("LIFERAY_MODE", "patched") == "vuln"
BANNER = os.environ.get("MOCK_LIFERAY", "Liferay Community Edition Portal")
# "catchall": a non-Liferay server that repeats every request unescaped
CATCHALL = os.environ.get("MOCK_CATCHALL", "") == "1"


def esc(value):
    return value if VULN else html.escape(value, quote=True)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html;charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        if not CATCHALL:
            self.send_header("Liferay-Portal", BANNER)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if CATCHALL:
            self._send(200, f"<html><body>{unquote(self.path)}</body></html>")
        elif url.path.startswith("/google_gadget/") and "/-/" in url.path:
            title = esc(unquote(url.path.split("/-/", 1)[1]))
            self._send(200, '<?xml version="1.0" encoding="UTF-8"?><Module>'
                       f'<ModulePrefs title="{title}"/><Content type="html"><![CDATA[]]></Content></Module>',
                       "text/xml")
        elif url.path == "/c/portal/comment/discussion/get_editor":
            query = parse_qs(url.query)
            namespace = esc(query.get("namespace", [""])[0])
            if query.get("p_p_isolated") == ["1"]:
                self._send(200, f"<script>iframe.attr(\n'aria-labelledby',\n\t'{namespace}Aria ' + x);</script>")
            else:
                self._send(200, "<div></div>")
        elif url.path.startswith("/en/web/guest/search"):
            action = esc(unquote(url.path))
            self._send(200, '<div class="portlet-search-bar" id="p_SearchBarPortlet">'
                       f'<form action="{action}" id="abcd_fm" method="get"></form></div>')
        elif url.path in ("/", "/web/guest"):
            self._send(200, "<html><body>Welcome</body></html>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
