#!/usr/bin/env python3
"""wpForo 3.0.4 / 3.0.5 mock: readme and recent page. MODE: vuln, patched, blocked (vulnerable version, injection filtered), other."""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
README = "/wp-content/plugins/wpforo/readme.txt"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _readme(self):
        version = "3.0.5" if MODE == "patched" else "3.0.4"
        name = "Some Other Plugin" if MODE == "other" else "wpForo Forum"
        return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, version))

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == README:
            return self._readme()
        if url.path == "/community/recent/" and MODE != "noforum":
            # Like wpForo, a "%20" left in the raw query string is stripped, not decoded.
            value = parse_qs(url.query.replace("%20", "")).get("wpfob", [""])[0]
            m = re.search(r"SLEEP\((\d)\)", value)
            if m and MODE in ("vuln", "other"):
                time.sleep(int(m.group(1)))
            return self._send(200, '<html><div id="wpforo-wrap" class="wpforo-recent">Recent</div></html>', "text/html")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
