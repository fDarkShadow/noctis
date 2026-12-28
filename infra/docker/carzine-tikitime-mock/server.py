#!/usr/bin/env python3
"""Search pages and style.css of the CarZine, TIJAJI and Tiki Time themes, readmes of Fare Calculator and
Dynamic URL SEO (CVE-2025-23981 to -23986,
CVE-2024-52470).

WP_MODE  vuln:    the search term is written unescaped, the released versions are announced.
         escaped: released versions, but the search term is HTML-encoded.
         version: released versions, no theme search page (a plain WordPress answer).
         patched: term encoded, newer versions announced.
         echo:    every request is echoed back (a server that reflects everything).
Each container serves one theme at a time, named by WP_THEME.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("WP_MODE", "patched")
THEME = os.environ.get("WP_THEME", "carzine")
THEMES = {
    "carzine": ("CarZine", "1.4.6", '<h1>Results for Search Term: "\n                 {}"</h1>'),
    "tijaji": ("TIJAJI", "1.43", '<h1>Search results for &quot;{}&quot;</h1>'),
    "tiki-time": ("Tiki Time", "1.3", '<h2>Search Results for "{}"</h2>'),
}
READMES = {
    "fare-calculator": "=== Fare Calculator ===\r\nContributors: GOPI KRISHNAN\r\nStable tag: 1.1\r\n",
    "dynamic-url-seo": "=== Dynamic URL SEO ===\r\n\r\nContributors: brainvireinfo\r\nStable tag: 5.3\r\nVersion: 1.1\r\n",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return "Apache"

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
            return self._send(200, "<html><body>" + unquote(self.path) + "</body></html>")
        for slug, text in READMES.items():
            if url.path == f"/wp-content/plugins/{slug}/readme.txt":
                if MODE == "patched":
                    text = text.replace("Stable tag: 1.1\r", "Stable tag: 1.2\r").replace("Stable tag: 5.3", "Stable tag: 1.2")
                return self._send(200, text, "text/plain")
        name, version, heading = THEMES[THEME]
        if url.path == f"/wp-content/themes/{THEME}/style.css":
            if MODE == "patched":
                version = "9.0"
            return self._send(200, f"/*\nTheme Name: {name}\nVersion: {version}\n*/\n", "text/css")
        if url.path == "/" and "s" in query:
            term = query["s"][0]
            if MODE in ("escaped", "patched"):
                term = html.escape(term)
            link = f'<link rel="stylesheet" href="/wp-content/themes/{THEME}/style.css">'
            body = "<p>Nothing found.</p>" if MODE == "version" else heading.format(term)
            return self._send(200, "<html><head>" + link + "</head><body>" + body + "</body></html>")
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
