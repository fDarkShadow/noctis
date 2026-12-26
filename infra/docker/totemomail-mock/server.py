#!/usr/bin/env python3
# Kiteworks Totemomail envelope servlet (CVE-2024-28064), files kept in memory.
# Modes: vuln (path traversal, read deletes), patched (rejects a messageId with a path), strip (keeps only the
# file name), sticky (returns the last written content for any messageId), other (not Totemomail).
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("TOTEMOMAIL_MODE", "patched")
ROOT = "/opt/totemomail/data/messages"
FILES = {}
LAST = [""]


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
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        name = q.get("messageId", "")
        if MODE == "other" or url.path != "/responsiveUI/EnvelopeOpenServlet" or not name:
            return self._send(404, "Not found")
        if MODE == "patched" and "/" in name:
            return self._send(400, "Invalid messageId")
        if MODE == "strip":
            name = posixpath.basename(name)
        path = posixpath.normpath(posixpath.join(ROOT, name))
        if q.get("envelopeAction") == "storeLoginChunkedImages":
            FILES[path] = LAST[0] = q.get("payload", "")
            return self._send(200, "OK")
        content = LAST[0] if MODE == "sticky" else FILES.pop(path, "")
        self._send(200, '<input type="hidden" id="encryptedContent" name="encryptedContent" value="%s"/>' % content)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
