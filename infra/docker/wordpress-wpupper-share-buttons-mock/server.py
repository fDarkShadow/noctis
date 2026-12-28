#!/usr/bin/env python3
"""WordPress + WPUpper Share Buttons mock (CVE-2024-4997).

WPUSB_MODE:
  vuln         3.43: sharing links with the text on the password page
  patched      3.50: no sharing links on the password page
  noprotected  3.43 on a site without protected content
  wpjson       3.43, REST API only under /wp-json/ (pretty permalinks)
  other        another site: every page carries e-mail links, no protected content
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WPUSB_MODE", "patched")
VERSION = "3.50" if MODE == "patched" else "3.43"
FORM = '<form action="/wp-login.php?action=postpass" class="post-password-form" method="post"></form>'
LINKS = ('<div class="wpusb-element-popup wpusb-item-email">'
         '<a href="mailto:?subject=Protected&#038;body=http%3A%2F%2Fsite%2F%3Fp%3D4\n%0A%0Atext%0A">Email</a></div>')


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

    def _list(self, kind):
        host = self.headers.get("Host", "localhost")
        items = []
        if kind == "posts":
            items.append({"link": "http://%s/?p=1" % host, "content": {"protected": False}})
            if MODE not in ("noprotected", "other"):
                items.append({"link": "http://%s/?p=4" % host, "content": {"protected": True}})
        return self._send(200, json.dumps(items), "application/json; charset=UTF-8")

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        route = query.get("rest_route", [""])[0]
        if MODE == "wpjson":
            route = url.path[len("/wp-json"):] if url.path.startswith("/wp-json/") else ""
            if query.get("rest_route"):
                return self._send(404, "Not found")
        if route in ("/wp/v2/posts", "/wp/v2/pages"):
            return self._list(route.rsplit("/", 1)[1])
        if url.path == "/wp-content/plugins/wpupper-share-buttons/readme.txt" and MODE != "other":
            return self._send(200, "=== WPUpper Share Buttons ===\nStable tag: %s\n" % VERSION, "text/plain")
        if url.path != "/":
            return self._send(404, "Not found")
        if MODE == "other":
            return self._send(200, FORM + LINKS)
        if query.get("p") == ["4"]:
            return self._send(200, ("" if MODE == "patched" else LINKS) + FORM)
        return self._send(200, "<p>Hello</p>" + LINKS)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
