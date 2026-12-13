#!/usr/bin/env python3
"""ht://Dig htsearch mock (CVE-2000-1191).

HTDIG_MODE:
  vuln       /cgi-bin/htsearch answers an "ht://Dig error" page quoting the configuration path
  vuln_bare  same, but only the bare request quotes "Unable to read ... file '<path>'"
  patched    htsearch answers a generic error without a path
  reflector  honeypot: every path answers 200 echoing the URL (no ht://Dig error text)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("HTDIG_MODE", "patched")

ERR = ("<html><head><title>htsearch error</title></head><body><h1>ht://Dig error</h1>"
       "<p>htsearch detected an error.  Please report this to the webmaster of this site "
       "by sending an e-mail to: <a href=\"mailto:webmaster@example.test\">webmaster@example.test</a> "
       "The error message is:</p><pre>%s</pre></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        uri, _, query = self.path.partition("?")
        if MODE == "reflector":
            self._send(200, "<html><body>You requested %s</body></html>" % self.path)
        elif uri == "/cgi-bin/htsearch" and MODE == "vuln" and query.startswith("config="):
            self._send(200, ERR % "Unable to read configuration file '/etc/htdig/noctis.conf'")
        elif uri == "/cgi-bin/htsearch" and MODE == "vuln_bare" and not query:
            self._send(200, ERR % "Unable to read main configuration file '/etc/htdig/htdig.conf'")
        elif uri == "/cgi-bin/htsearch" and MODE == "patched":
            self._send(200, "<html><body>Search is unavailable.</body></html>")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
