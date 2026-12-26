#!/usr/bin/env python3
"""WordPress with Create by Mediavine, Simple Job Board and WPvivid Backup (CVE-2024-1711, -1813, -1981).

LOT_MODE: vuln | patched | nocard (vulnerable Mediavine, no card) | catchall (print view answers every query) |
other (another product's readme files).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT_MODE", "patched")
OLD = MODE != "patched"


def readme(title, version, tag=None):
    return "=== %s ===\nContributors: lab\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* notes\n" % (
        title, tag or version, version)


def readmes():
    if MODE == "other":
        return {"mediavine-create/README.txt": readme("Another Plugin", "1.0.0"),
                "simple-job-board/README.txt": readme("Another Plugin", "1.0.0"),
                "wpvivid-backuprestore/readme.txt": readme("Another Plugin", "0.9.60")}
    return {
        "mediavine-create/README.txt": readme("Create by Mediavine", "1.9.4" if OLD else "1.9.5", "trunk"),
        "simple-job-board/README.txt": readme("Simple Job Board", "2.11.0" if OLD else "2.11.1"),
        "wpvivid-backuprestore/readme.txt": readme(
            "Migration, Backup, Staging - WPvivid Backup and Migration Plugin", "0.9.68" if OLD else "0.9.69"),
    }


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _card(self, query):
        card = '<!DOCTYPE html><html><head><title>Lab card - lab</title></head><body class="mv-create-print"></body></html>'
        if MODE == "catchall":
            return self._send(200, card)
        col = query.get("id[col]", [None])[0]
        key = query.get("id[key]", [None])[0]
        if col is None:
            return self._send(200, card)
        if MODE == "patched":
            return self._send(400, '{"code":"rest_invalid_param"}', "application/json")
        m = re.fullmatch(r"(\d+)\*(\d+)", col)
        if MODE != "nocard" and m and key is not None and int(m[1]) * int(m[2]) == int(key):
            return self._send(200, card)
        self._send(404, "No Card with ID found")

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        route = query.get("rest_route", [""])[0] or url.path.replace("/wp-json", "", 1)
        if re.fullmatch(r"/mv-create/v1/creations/\d+/print", route) and MODE != "other":
            return self._card(query)
        if url.path == "/":
            return self._send(200, "<html><body>WordPress</body></html>")
        for name, body in readmes().items():
            if url.path == "/wp-content/plugins/" + name:
                return self._send(200, body, "text/plain")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
