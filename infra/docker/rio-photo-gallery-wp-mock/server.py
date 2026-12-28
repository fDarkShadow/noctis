#!/usr/bin/env python3
"""WordPress with the Rio Photo Gallery plugin (CVE-2025-23597).

RIO_MODE     vuln: the breadcrumb prints alb raw; patched: it is escaped and the readme announces 0.2
RIO_PREFIX   directory WordPress lives under (default "")
RIO_VARIANT  nogallery: no published page shows a gallery
             catchall: every path echoes alb raw, without the plugin
"""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("RIO_MODE", "patched") == "vuln"
PREFIX = os.environ.get("RIO_PREFIX", "")
VARIANT = os.environ.get("RIO_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        alb = query.get("alb", [""])[0]
        if VARIANT == "catchall":
            return self._send(200, "<html><body>" + alb + "</body></html>")
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found", "text/plain")
        path = url.path[len(PREFIX):]
        if path == "/wp-content/plugins/rio-photo-gallery/readme.txt":
            version = "0.1" if VULN else "0.2"
            return self._send(200, "=== Rio Photo Gallery ===\nTags: Photo Gallery\nStable tag:" + version + "\n", "text/plain")
        route = query.get("rest_route", [""])[0]
        if path == "/" and route:
            items = []
            link = "http://" + self.headers.get("Host", "localhost") + PREFIX
            if route == "/wp/v2/pages":
                items.append({"link": link + "/sample-page/"})
                if VARIANT != "nogallery":
                    items.append({"link": link + "/gallery/"})
            return self._send(200, json.dumps(items).replace("/", "\\/"), "application/json")
        if path == "/sample-page/":
            return self._send(200, "<h1>Sample Page</h1>")
        if path == "/gallery/" and VARIANT != "nogallery":
            if not alb:
                return self._send(200, '<div class="row gallery_plugin" id="gallery_div"></div>')
            shown = alb if VULN else html.escape(alb)
            return self._send(200, '<div class="bread-crumb plugin_breadcrumb">\n<a href=" /gallery"> Gallery </a> >> ' + shown
                              + '  </div>\n<div id="riogallery2" class="wrapper row gallery_photos gallery_plugin">Images not found</div>')
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
