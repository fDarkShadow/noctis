#!/usr/bin/env python3
"""AWStats awredir.pl mock — reflected 'url' parameter.

AWREDIR_MODE:
  vuln     — awredir.pl echoes the url value raw in its error page (AWStats 6.95/7.0).
  patched  — the value is HTML-encoded (7.1).
  echo     — not AWStats: every *.pl script echoes the value raw (control must reject).
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("AWREDIR_MODE", "patched")


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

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
        val = parse_qs(url.query, keep_blank_values=True).get("url", [""])[0]
        if MODE == "echo" and url.path.endswith(".pl"):
            return self._send(200, "<html><body>%s</body></html>" % val)
        if url.path == "/cgi-bin/awredir.pl":
            shown = val if MODE == "vuln" else esc(val)
            return self._send(200, "<html><body>Error: Bad redirection url: %s</body></html>" % shown)
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
