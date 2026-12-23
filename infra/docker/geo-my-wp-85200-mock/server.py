#!/usr/bin/env python3
"""GEO my WP info-window file inclusion mock (CVE-2026-85200).

GEO_MODE: vuln, patched, other (answers the OPML export to every request).
GEO_PREFIX: WordPress sub-directory. GEO_POST: id of the only published post.
"""
import os
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("GEO_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
    PREFIX = os.environ.get("GEO_PREFIX", "")
    POST = os.environ.get("GEO_POST", "1")
    OPML = ('<?xml version="1.0"?>\n<opml version="1.0">\n<head>\n<title>Links for test</title>\n'
            '<!-- generator="WordPress/6.8" -->\n</head>\n<body>\n</body>\n</opml>\n')

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "other":
            self._send(200, self.OPML, "text/xml")
        elif url.path == self.PREFIX + "/" and parse_qs(url.query).get("rest_route") == ["/wp/v2/posts"]:
            self._send(200, '[{"id":%s}]' % self.POST)
        else:
            self._send(404, "not found", "text/plain")

    def do_POST(self):
        form = parse_qs(self._form())
        if MODE == "other":
            self._send(200, self.OPML, "text/xml")
        elif self.path != self.PREFIX + "/wp-admin/admin-ajax.php" or form.get("action") != ["gmw_info_window_init"]:
            self._send(404, "not found", "text/plain")
        elif MODE != "vuln":
            self._send(400, "There was a problem loading this content.", "text/html")
        elif form.get("location[object_id]") != [self.POST]:
            self._send(500, "<p>There has been a critical error on this website.</p>", "text/html")
        elif form.get("form[info_window_template][content_path]") == ["../wp-links-opml.php"]:
            self._send(200, self.OPML, "text/html")
        else:
            self._send(200, "", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
