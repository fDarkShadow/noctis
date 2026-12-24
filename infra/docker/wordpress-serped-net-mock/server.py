#!/usr/bin/env python3
"""SERPed.net mock: CVE-2025-28998 wp-load.php inclusion."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("SERPED_MODE", "patched")

OPML = ('<?xml version="1.0"?>\n<opml version="1.0">\n\t<head>\n\t\t<title>Links for Lab</title>\n'
        '\t\t<!-- generator="WordPress/6.8.3" -->\n\t</head>\n\t<body>\n</body>\n</opml>\n')

PLUGIN = "/wp-content/plugins/serped-net/"
SCRIPT = PLUGIN + "inc/pages/icp.keyword.stats.generate.php"
README = "=== SERPed.net ===\nContributors: serpednet\nStable tag: %s\n"
CSV = '"Global Keyword Count"\nNo.,Keyword,"Keyword Count"\n"No data available"\n'


class Handler(BaseHTTPRequestHandler):
    """Modes: vuln (3.8, old build), vuln_blocked (3.8, direct access to the script denied), patched (4.6,
    fixed build: the script exits), catchall (4.6, every POST answers the export), other."""

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "other":
            return self._send(404, "Not found")
        if path == PLUGIN + "readme.txt":
            return self._send(200, README % ("4.6" if MODE in ("patched", "catchall") else "3.8"), "text/plain")
        return self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if MODE == "other" or urlsplit(self.path).path != SCRIPT:
            return self._send(404, "Not found")
        if MODE == "vuln_blocked":
            return self._send(403, "Forbidden")
        download = form.get("download", [""])[0]
        if MODE == "catchall" or (MODE == "vuln" and download == "../" * 5):
            return self._send(200, CSV, "text/csv;charset=UTF-8",
                              [("Content-Disposition", 'attachment; filename="keyword.stats.csv"')])
        return self._send(200, "")

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
