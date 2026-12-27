#!/usr/bin/env python3
"""SEO Tools WordPress plugin (CVE-2024-13853). SEOTOOLS_MODE vuln|patched; SEOTOOLS_PHP: "mysql" (old extension, both messages),
"modern" (default, only the message of the RSS reader) or "blocked" (direct PHP access refused).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("SEOTOOLS_MODE", "patched") == "vuln"
PHP = os.environ.get("SEOTOOLS_PHP", "modern")
DIR = "/wp-content/plugins/seo-automatic-seo-tools/"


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
        if url.path == DIR + "readme.txt":
            self._send(200, "=== SEO Tools ===\nStable tag: %s\n" % ("4.0.7" if VULN else "4.0.8"), "text/plain")
        elif url.path == DIR + "feedcommander/rssread.php":
            if PHP == "blocked":
                self._send(403, "Forbidden")
                return
            src = parse_qs(url.query).get("src", [""])[0]
            if not VULN:
                src = html.escape(src)
            body = "Failed to fetch %s and cache is off" % src
            if PHP == "mysql":
                body += ('<div style="padding:5px;"><p class="rss-item"><em>Error:</em> Feed failed! Causes may be '
                         '(1) No data  found for RSS feed %s; (2) There are no items are available for this feed;</p></div>' % src)
            else:
                body += "<br />\n<b>Fatal error</b>:  Call to undefined function mysql_connect()<br />"
            self._send(200, body)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
