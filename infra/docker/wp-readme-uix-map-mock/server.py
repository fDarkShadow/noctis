#!/usr/bin/env python3
"""WordPress plugin mock: one public file (readme.txt) and the Uix Page Builder map file.

WPM_PATH/WPM_BODY  public text file and its content, served under WPM_PREFIX
UIX_MAP            "" no map file; "vuln" (1.7.3: parameter written as sent); "patched" (1.7.5: escaped);
                   "inactive" (plugin disabled: fatal error)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PATH = os.environ.get("WPM_PATH", "")
BODY = os.environ.get("WPM_BODY", "").replace("\\n", "\n")
PREFIX = os.environ.get("WPM_PREFIX", "")
UIX_MAP = os.environ.get("UIX_MAP", "")
MAP = "/wp-content/plugins/uix-page-builder/includes/uixpbform/functions/google-map.php"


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

    def do_GET(self):
        url = urlsplit(self.path)
        if PATH and url.path == PREFIX + PATH:
            self._send(200, BODY, "text/plain; charset=UTF-8")
        elif UIX_MAP and url.path == PREFIX + MAP:
            if UIX_MAP == "inactive":
                self._send(500, "<p>There has been a critical error on this website.</p>")
                return
            width = parse_qs(url.query).get("width", ["100%"])[0]
            # WordPress adds slashes to the query string before the file reads it
            width = width.replace("\\", "\\\\").replace('"', '\\"').replace("'", "\\'")
            if UIX_MAP == "patched":
                width = html.escape(width)
            self._send(200, '<div class="uix-pb-map-output site-google-map"><div class="google-map-area">'
                       '<div id="google-container-6b328cd8f043a" style="position: relative; width: %s; height: 285px;">'
                       "</div></div></div>" % width)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
