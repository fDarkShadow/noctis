#!/usr/bin/env python3
"""SPIP sitemap mock for CVE-2026-72708.

SPIP_MODE: vuln (4.4.16, the annee condition reaches the query), empty (4.4.16 without any article),
patched (4.4.18, the value is quoted), other (another product reflecting the request).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SPIP_MODE", "patched")
VERSION = "4.4.18" if MODE == "patched" else "4.4.16"
ROOT = "http://spip.example/"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "other":
            return self._send(200, "<html><body>%s sitemaps.org/schemas/sitemap <loc></body></html>"
                              % self.path, "text/html")
        query = parse_qs(url.query)
        if url.path != "/spip.php" or query.get("page") != ["sitemap.xml"]:
            return self._send(404, "Not found", "text/plain")
        urls = [ROOT]
        if MODE != "empty":
            annee = query.get("annee", [""])[0]
            m = re.fullmatch(r"IF\((\d+)=(\d+),YEAR\(date\),0\)", annee)
            # Only the vulnerable escaper lets the expression run; quoted, it matches no year.
            if not annee or (MODE == "vuln" and m and m.group(1) == m.group(2)):
                urls.append(ROOT + "spip.php?article1")
        body = ('<?xml version="1.0" encoding="UTF-8"?>\n'
                '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
                + "".join("<url>\n\t<loc>%s</loc>\n</url>\n" % u for u in urls) + "</urlset>\n")
        self._send(200, body, "text/xml; charset=utf-8",
                   [("Composed-By", "SPIP %s @ www.spip.net + %slocal/config.txt" % (VERSION, ROOT))])


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
