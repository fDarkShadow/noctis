#!/usr/bin/env python3
"""Mock for CVE-2018-6200 (vBulletin redirector.php open redirect)."""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

# vuln: redirector.php reflects url (plain or base64) in a meta refresh;
# vuln_b64: only the base64-encoded url is accepted (plain URLs rejected);
# patched: redirector.php rejects the foreign URL;
# decoy: page echoes the url value but is not the Redirecting interstitial;
# catchall: every path returns 200 with the query echoed.
MODE = os.environ.get("VBULLETIN_6200_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        url = q.get("url", [""])[0]
        if MODE == "catchall":
            self._send(200, "<html><body>%s</body></html>" % url)
        elif u.path == "/redirector.php" and url:
            if MODE == "decoy":
                self._send(200, "<html><head><title>Search</title></head><body>%s</body></html>" % url)
            elif MODE in ("vuln", "vuln_b64"):
                target = url
                if MODE == "vuln_b64" and url.startswith("http"):
                    target = ""
                elif not url.startswith("http"):
                    try:
                        target = base64.b64decode(url).decode()
                    except Exception:
                        target = ""
                if target.startswith("http"):
                    self._send(200, '<html><head><title>Redirecting...</title>'
                               '<meta http-equiv="refresh" content="0; URL=%s"></head>'
                               '<body><a href="%s">Redirecting...</a><input type="hidden" name="url" value="%s"></body></html>'
                               % (target, target, url))
                else:
                    self._send(200, "invalid URL being redirected")
            else:
                self._send(200, "invalid URL being redirected")
        else:
            self._send(404, "Not found")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
