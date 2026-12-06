#!/usr/bin/env python3
"""WordPress Contus (Apptha) Video Gallery mock — CVE-2015-2065.

Emulates wp-admin/admin-ajax.php?action=rss&type=video&vid=<n>, whose `vid`
parameter (plugin < 2.8) is concatenated unquoted into the video query, and the
plugin's feed script /wp-content/plugins/contus-video-gallery/videogalleryrss.php.

vuln mode (CONTUS_MODE=vuln): an injected `(SELECT n FROM (SELECT(SLEEP(s)))x)`
sleeps s seconds once (derived table materialised once).
patched mode: vid is cast to an integer; the trailing SQL is ignored.
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

VULN_MODE = os.environ.get("CONTUS_MODE", "patched") == "vuln"

PLUGIN_RSS = "/wp-content/plugins/contus-video-gallery/videogalleryrss.php"
AJAX = "/wp-admin/admin-ajax.php"
SLEEP_RE = re.compile(r"\(\s*SELECT\s+\d+\s+FROM\s+\(\s*SELECT\s*\(\s*SLEEP\s*\(\s*(\d+)\s*\)\s*\)\s*\)\s*\w+\s*\)", re.I)

RSS = ('<?xml version="1.0" encoding="UTF-8"?><rss version="2.0" '
       'xmlns:atom="http://www.w3.org/2005/Atom"><channel><title>Videos</title>'
       '<atom:link href="http://localhost%s" rel="self" type="application/rss+xml" />'
       '<item><title>Demo</title><guid>http://localhost/?videogallery=demo</guid>'
       '<link>http://localhost/?videogallery=demo</link></item></channel></rss>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/rss+xml; charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        qs = parse_qs(url.query, keep_blank_values=True)
        if url.path == PLUGIN_RSS:
            self._send(200, RSS % PLUGIN_RSS)
        elif url.path == AJAX and qs.get("action", [""])[0] == "rss":
            vid = qs.get("vid", [""])[0]
            if VULN_MODE:
                s = SLEEP_RE.search(vid)
                if s:
                    time.sleep(min(int(s.group(1)), 15))
            self._send(200, RSS % PLUGIN_RSS)
        else:
            self._send(404, "<html><body>Not Found</body></html>", "text/html")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
