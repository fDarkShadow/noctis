#!/usr/bin/env python3
"""MediaWiki mock — CVE-2011-1765 (api.php dangerous-extension XSS).

MEDIAWIKI_MODE:
  vuln       GET /w/api%2Ephp?...siprop=<x>.shtml answers the API's unrecognised-siprop warning
             with the value unescaped.
  patched    the same request is refused: 403 "Invalid file extension found in PATH_INFO or
             QUERY_STRING."
  reflector  not MediaWiki: the raw request line is echoed back.
MediaWiki is served under /w.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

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
            return self._send(200, "echo: %s" % unquote(self.path))
        url = urlsplit(self.path)
        if unquote(url.path) != BASE + "/api.php":
            return self._send(404, "Not Found")
        q = parse_qs(url.query)
        siprop = q.get("siprop", [""])[0]
        if MODE == "patched" and siprop.endswith(".shtml"):
            return self._send(403, "Invalid file extension found in PATH_INFO or QUERY_STRING.")
        self._send(200, '{"warnings":{"siteinfo":{"*":"Unrecognized value for parameter '
                        "'siprop': %s\"}},\"query\":{}}" % siprop, "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
