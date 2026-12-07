#!/usr/bin/env python3
import os
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("TORRENTVOLVE_MODE", "patched") == "vuln"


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
        u = urlsplit(self.path)
        if u.path == "/archive.php":
            name = parse_qs(u.query).get("deleteTorrent", [None])[0]
            status = ""
            # Vulnerable 1.4: unlink($userDir . '/' . $_GET['deleteTorrent']) then
            # echo of the name — the mock never removes anything.
            if VULN_MODE and name is not None:
                status = '  <div class="divStatus">%s deleted.</div>\n' % name
            self._send(200, "<html><head><title>TorrentVolve</title></head><body>\n"
                            "<h1>Archive</h1>\n%s</body></html>" % status)
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
