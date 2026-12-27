#!/usr/bin/env python3
"""WPSPX, WPOptin, SSV MailChimp and Ahime Image Printer. LOT4185_MODE:
vuln, patched (fixed or absent code), other (another product's readmes),
version (WPSPX include proof unavailable), catchall (same answer to everything),
oldname (WPOptin 1.0.0 readme title)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("LOT4185_MODE", "patched")
OPML = ('<?xml version="1.0"?>\n<opml version="1.0">\n<head><title>Links for t</title>\n'
        '<!-- generator="WordPress/6.1.1" -->\n</head>\n<body>\n</body>\n</opml>\n')
INCLUDE = "../../../../../../wp-links-opml"


def readme(path):
    fixed = MODE == "patched"
    other = MODE == "other"
    plugins = {
        "/wp-content/plugins/wpspx/readme.txt": ("WPSPX", "1.0.3" if fixed else "1.0.2"),
        "/wp-content/plugins/wpoptin/README.txt": (
            "WP Optin - Subscribers, Lead Gneration, Sales and Promotions" if MODE == "oldname"
            else "Top Bar - PopUps - by WPOptin",
            "2.0.2" if fixed else "1.0.0" if MODE == "oldname" else "2.0.1"),
    }
    if path in plugins:
        name, version = plugins[path]
        name = "Another Plugin" if other else name
        return "=== %s ===\r\nStable tag: %s\r\n" % (name, version)
    if path == "/wp-content/plugins/ssv-mailchimp/readme.txt":
        name = "Another Plugin" if other else "SSV MailChimp"
        version = "3.1.6" if fixed else "3.1.5"
        return "=== %s ===\r\nStable tag: trunk\r\n\r\n== Changelog ==\r\n= %s =\r\n* x\r\n\r\n= 3.1.4 =\r\n" % (name, version)
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "catchall":
            return self._send(200, OPML + "error")
        body = readme(url.path)
        if body is not None:
            return self._send(200, body, "text/plain")
        resource = parse_qs(url.query).get("resource", [None])[0]
        if url.path == "/" and resource is not None and MODE == "vuln":
            return self._send(200, OPML if resource == INCLUDE else "", "text/xml")
        if url.path == "/":
            return self._send(200, "<html><body>Home</body></html>")
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        if MODE == "catchall":
            return self._send(200, "error")
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if form.get("action") == ["ahime_image_download_zip"] and MODE in ("vuln", "version"):
            return self._send(200, "error")
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
