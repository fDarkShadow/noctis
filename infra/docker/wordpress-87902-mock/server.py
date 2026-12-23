#!/usr/bin/env python3
"""WordPress page template lookup mock (CVE-2026-87902).

WP_MODE: vuln (6.8.3, theme with page-templates/), patched (6.8.10),
nodir (6.8.3, theme without a page- directory), hidden (vulnerable lookup,
no version announced), catchall (every page_id request answers OPML).
"""
import os
from urllib.parse import parse_qs, unquote, urlsplit
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("WP_MODE", "patched")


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

    def do_GET(self):
        url = urlsplit(self.path)
        q = parse_qs(url.query)
        version = "6.8.10" if MODE == "patched" else "6.8.3"
        opml = '<?xml version="1.0" encoding="UTF-8"?>\n<opml version="1.0">\n<head><title>Links</title></head><body></body></opml>'
        if "rest_route" in q:
            return self._send(200, '[{"id":7}]')
        if "page_id" in q:
            name = unquote(q.get("pagename", [""])[0])
            found = name == "templates/../../../../wp-links-opml"
            if MODE == "catchall" or (found and MODE in ("vuln", "hidden") and q["page_id"] == ["7"]):
                return self._send(200, opml, "text/xml")
        if url.path != "/":
            return self._send(404, "Not found", "text/html")
        meta = "" if MODE in ("hidden", "catchall") else '<meta name="generator" content="WordPress %s" />' % version
        self._send(200, "<html><head><title>Blog</title>%s</head><body></body></html>" % meta, "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
