#!/usr/bin/env python3
"""MediaWiki mock — CVE-2014-2244 (api.php HTML-format XSS).

MEDIAWIKI_MODE:
  vuln       GET /w/api.php?...format=jsonfm prints the text parameter back as
             an unquoted-attribute link, keeping the injected onmouseover.
  patched    same page, the text is HTML-escaped.
  static     the page always prints onmouseover=alert(document.cookie) —
             a per-scan marker is required.
  reflector  not MediaWiki: the raw request line is echoed back.
MediaWiki is served under /w.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MEDIAWIKI_MODE", "patched")
BASE = "/w"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "reflector":
            return self._send(200, "<html><title>MediaWiki API</title><body>>%s</body></html>" % self.path)
        url = urlsplit(self.path)
        q = parse_qs(url.query)
        if url.path != BASE + "/api.php" or q.get("format") != ["jsonfm"]:
            return self._send(404, "Not Found")
        text = q.get("text", [""])[0]
        if MODE == "static":
            text = "api.php?http://onmouseover=alert(document.cookie)//"
        if MODE == "patched":
            link = html.escape("api.php?<a href=%s>%s</a>" % (text[8:], text[8:]))
        else:
            link = "api.php?<a href=%s>%s</a>" % (text[len("api.php?"):], text[len("api.php?"):])
        self._send(200, "<html><head><title>MediaWiki API Result</title></head><body>"
                        "<br/><big><b>MediaWiki API</b></big><pre class=\"api-pretty-content\">"
                        "{\"parse\": {\"title\": \"Foo\", \"text\": \"<p>%s</p>\"}}</pre></body></html>" % link)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
