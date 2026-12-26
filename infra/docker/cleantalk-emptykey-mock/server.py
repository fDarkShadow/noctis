#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

# vuln: 6.44 without access key; keyed: 6.44 with a key; patched: 6.45 without key; silent: 6.44 with remote calls
# filtered (version only); catchall: answers UNKNOWN_ACTION_METHOD whatever the token
MODE = os.environ.get("CLEANTALK_MODE", "patched")
VERSION = "6.45" if MODE == "patched" else "6.44"
EMPTY = "d41d8cd98f00b204e9800998ecf8427e"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == "/wp-content/plugins/cleantalk-spam-protect/readme.txt":
            return self._send(200, "=== Spam protection, Anti-Spam, FireWall by CleanTalk ===\nStable tag: %s\n" % VERSION,
                              "text/plain")
        if url.path == "/" and query.get("spbc_remote_call_action") == ["check_website"] and MODE != "silent":
            accepted = MODE == "catchall" or (MODE == "vuln" and query.get("spbc_remote_call_token") == [EMPTY])
            error = "UNKNOWN_ACTION_METHOD" if accepted else ("FORBIDDEN" if MODE == "patched" else "WRONG_TOKEN")
            return self._send(200, 'FAIL {"error":"%s"}' % error)
        if url.path == "/":
            return self._send(200, "<html><body>Home</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
