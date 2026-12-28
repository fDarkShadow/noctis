#!/usr/bin/env python3
"""WordPress mock for Photo Express for Google, Teleport, Arrow Maps and WP Colorful Tag Cloud.

MOCK_PRODUCT picks the plugin. MOCK_MODE: vuln, patched, other (another plugin's readme at the same
path), inactive (photo express: files present, the hook does not run),
dropprobe (photo express: the probe request is closed without a reply), reflector (every URL echoes
the error parameter, no plugin installed). MOCK_PREFIX moves WordPress to a subdirectory.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")


def stable(title, intro, version):
    return (f"=== {title} ===\nRequires at least: 3.0\nStable tag: {version}\n\n{intro}\n\n"
            f"== Changelog ==\n\n= {version} =\n* Release.\n")


def readme():
    fixed = MODE == "patched"
    if PRODUCT == "teleport":
        return ("teleport", stable("Teleport", "Press w to open the teleporter.", "1.2.5" if fixed else "1.2.4"))
    if PRODUCT == "arrow":
        return ("ap-google-maps", stable("Arrow Maps - Custom Maps for WordPress",
                                         "Google Maps plugin with many styles.", "1.0.10" if fixed else "1.0.9"))
    if PRODUCT == "tagcloud":
        title = "Plugin Name"
        return ("wp-colorful-tag-cloud", stable(title, "WP Colorful Tag Cloud displays a tag cloud.",
                                                "2.0.2" if fixed else "2.0.1"))
    version = "0.3.3" if fixed else "0.3.2"
    return ("photo-express-for-google",
            "=== Plugin Name ===\nContributors: thhake\nRequires at least: 3.7\n\n"
            "This is an unofficial\nfork of \"Picasa and Google Plus Express\" that fixes google authentication.\n\n"
            f"== Changelog ==\n\n= todo =\n* Later.\n\n= {version} =\n* Release.\n\n= 0.3.1 =\n* Older.\n")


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
        error = parse_qs(url.query).get("error", [""])[0]
        if MODE == "reflector":
            return self._send(200, error)
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        slug, text = readme()
        if path == f"/wp-content/plugins/{slug}/readme.txt":
            if MODE == "other":
                text = stable("Another Plugin", "Something else.", "0.1")
            return self._send(200, text, "text/plain")
        if PRODUCT == "photoexpress" and path == "/wp-admin/admin-post.php":
            if MODE == "dropprobe":
                self.close_connection = True
                return None
            if MODE == "vuln":
                return self._send(200, error)
            if MODE == "patched":
                return self._send(200, html.escape(error))
            return self._send(200, "")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
