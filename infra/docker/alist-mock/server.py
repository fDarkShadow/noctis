#!/usr/bin/env python3
"""AList /i/<base64>.plist (CVE-2024-47067).

ALIST_MODE  vuln     3.28.0: the link is copied into the CDATA section as is
            patched  3.29.0: < and > become [ and ]
            other    a site that answers every path with an HTML page quoting it
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("ALIST_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):

        url = self.path.split("?")[0]
        if MODE == "other":
            return self._send(200, "<html><body>%s</body></html>" % unquote(url))
        if not (url.startswith("/i/") and url.endswith(".plist")):
            return self._send(404, "Not found", "text/plain")
        name = url[3:-len(".plist")].replace("-", "+").replace("_", "/")
        try:
            parts = base64.b64decode(name, validate=True).decode().split("/")
        except ValueError:
            parts = []
        if len(parts) != 2:
            return self._send(200, '{"code":400,"message":"malformed link","data":null}', "application/json")
        link = unquote(parts[0])
        if MODE == "patched":
            link = link.replace("<", "[").replace(">", "]")
        self._send(200, '<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
                   '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0"><dict><key>url</key>'
                   '<string><![CDATA[%s]]></string></dict></plist>' % link, "application/xml;charset=utf-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
