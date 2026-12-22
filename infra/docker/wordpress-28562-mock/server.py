#!/usr/bin/env python3
"""wpForo 2.4.14 / 2.4.15 mock: readme and recent page. MODE: vuln, patched, noforum (readme only), lagging (vulnerable tag, injection blocked), other."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WPFORO_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode("latin-1")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        version = "2.4.15" if MODE == "patched" else "2.4.14"
        if url.path == "/wp-content/plugins/wpforo/readme.txt":
            name = "Some Other Plugin" if MODE == "other" else "wpForo Forum"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, version))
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
