#!/usr/bin/env python3
import os, ssl, threading
from html import escape
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("ARTICLEFR_MODE", "patched") == "vuln"

# ArticleFR fingerprint footer — served on /index.php in both modes. The NASL
# fetches <dir>/index.php and requires 'Powered by ... >ArticleFR' before
# sending the payload. The rate.php version reflection below is server-computed
# (version()), not echoed from the URL, and does NOT carry the fingerprint (a
# real rate.php returns a bare rating fragment).
FINGERPRINT = ('<div id="footer">Powered by '
               '<a href="http://www.articlefr.com/">ArticleFR</a></div>')

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path
        # index.php — ArticleFR fingerprint page (NASL get_app_location probe).
        if p == "/" or p == "/index.php" or p.startswith("/index.php?"):
            self._send(200,
                "<html><body><h1>ArticleFR CMS</h1>%s</body></html>" % FINGERPRINT)
        # rate.php — the injectable 'id' parameter of the rating endpoint.
        elif p.startswith("/rate.php") and "act=set" in p:
            if VULN_MODE and "union" in p.lower() and "id=0" in p.lower():
                # Vulnerable: the UNION SELECT reflects version() into the
                # rating response -> matches scored.*from.([0-9.]+)
                self._send(200,
                    "<html><body>"
                    "<div class=\"rating\">Already scored. Result from 5.5.38</div>"
                    "</body></html>")
            else:
                # Patched (or benign request): normal rating ack, no reflection.
                self._send(200,
                    "<html><body>"
                    "<div class=\"rating\">Thanks for rating.</div></body></html>")
        # search/v/ — the 'q' parameter is echoed in the results page (CVE-2015-1363).
        elif p.startswith("/search/v/"):
            q = parse_qs(urlsplit(p).query).get("q", [""])[0]
            shown = q if VULN_MODE else escape(q)
            self._send(200,
                "<html><body><h1>ArticleFR CMS</h1><h2>Search results for: %s</h2>%s</body></html>"
                % (shown, FINGERPRINT))
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
