#!/usr/bin/env python3
"""Photo Video Store zoomer page and Predict When question form (CVE-2025-23478 / CVE-2025-23484).

PVS_MODE  vuln:    request values are written back with only WordPress's backslash quoting.
          patched: they are HTML-encoded (esc_attr).
          echo:    every page echoes the raw request (a server that reflects everything).
          none:    a WordPress site without either page.
PW_README readme.txt body of Predict When
"""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PVS_MODE", "patched")
README = os.environ.get("PW_README", "")
PAGE = "/ask/"


def quote(value):
    if MODE == "vuln":
        return value.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"')
    return html.escape(value)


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
        query = parse_qs(url.query)
        if MODE == "echo":
            return self._send(200, "<html><body>" + self.path + "</body></html>")
        host = self.headers.get("Host")
        if url.path == "/wp-content/plugins/predict-when/readme.txt" and README:
            return self._send(200, README, "text/plain")
        if MODE != "none" and query.get("pvs_page") == ["zoomer"] and url.path == "/":
            v = {k: quote(query.get(k, [""])[0]) for k in ("id", "x1", "x0", "y1", "y0", "z", "width", "height")}
            return self._send(200, f"<img src='http://{host}/image/?" + "&".join(f"{k}={x}" for k, x in v.items()) + "'>")
        if MODE != "none" and url.path == "/wp-json/wp/v2/pages":
            link = f"http://{host}{PAGE}".replace("/", "\\/")
            return self._send(200, '[{"link":"' + link + '"}]', "application/json")
        return self._send(404, "Not found", "text/plain")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if MODE == "echo":
            return self._send(200, "<html><body>" + data + "</body></html>")
        if MODE != "none" and urlsplit(self.path).path == PAGE:
            name = quote(parse_qs(data).get("predictwhen_name", [""])[0])
            return self._send(200, '<html><body><input type="text" id="form-name" name="predictwhen_name" value="'
                              + name + '" size="40"></body></html>')
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
