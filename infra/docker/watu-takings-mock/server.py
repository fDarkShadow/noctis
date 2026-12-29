#!/usr/bin/env python3
"""Lot 6153: the Watu Quiz public results list ([watu-takings] shortcode).

LOT6153_MODE:
  vuln     3.4.2, the sort links carry request values unescaped
  patched  3.4.3, the values are HTML escaped
  escaped  3.4.2 readme but a page that escapes the values (backported fix)
  nopage   3.4.2 readme and no results page
  other    another plugin's readme and a page that echoes the query without a results list
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT6153_MODE", "patched")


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
        query = parse_qs(url.query, keep_blank_values=True)
        if url.path == "/wp-content/plugins/watu/readme.txt":
            title = "Another Quiz" if MODE == "other" else "Watu Quiz"
            version = "3.4.3" if MODE == "patched" else "3.4.2"
            return self._send(200, "=== %s ===\nContributors: prasunsen, wakeop\nStable tag: %s\n" % (title, version), "text/plain")
        if url.path == "/" and "rest_route" in query:
            links = "" if MODE == "nopage" else '{"link":"http:\\/\\/lab.invalid\\/results\\/"}'
            return self._send(200, "[%s]" % links, "application/json")
        if url.path == "/results/" and MODE != "nopage":
            # WordPress adds slashes to request values before the plugin reads them.
            value = query.get("dnf", [""])[0].replace('"', '\\"')
            if MODE in ("patched", "escaped"):
                value = html.escape(value)
            table = "" if MODE == "other" else ' class="widefat watu-table"'
            return self._send(200, '<table%s><thead><tr><th><a href="http://lab.invalid/results/?exam_id=1&#038;ob=tT.date'
                                   '&#038;dn=&#038;dnf=%s&#038;email=&#038;emailf=">Date</a></th></tr></thead></table>' % (table, value))
        if url.path == "/":
            return self._send(200, "<html>home</html>")
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
