#!/usr/bin/env python3
"""wpForo member template action (CVE-2026-119155). Modes: vuln (3.2.2, the sleep is obeyed), patched (3.2.3),
noforum (3.2.2, readme only), noreadme (injectable, no readme),
canonical (injectable, the site is configured under another host name), other (another plugin)."""
import os
import re
import time
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("WPFORO119155_MODE", "patched")
NONCE = "7c1b0e9a52"
CANONICAL = "forum.example.com"
SLEEP = re.compile(r"^x'\) OR \(SELECT 1 FROM \(SELECT SLEEP\((\d)\)\)a\d+\)=2-- -$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/wp-content/plugins/wpforo/readme.txt":
            if MODE == "noreadme":
                return self._send(404, "Not found")
            name = "Some Other Plugin" if MODE == "other" else "wpForo Forum"
            version = "3.2.3" if MODE == "patched" else "3.2.2"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, version))
        if path == "/community/" and MODE not in ("noforum", "other"):
            host = CANONICAL if MODE == "canonical" else self.headers.get("Host", "")
            page = ('<html><div id="wpforo-wrap"></div><script>var wpforo = {"ajax_url":'
                    '"http:\/\/%s\/wp-admin\/admin-ajax.php","nonces":'
                    '{"wpforo_get_member_template":"%s"}};</script></html>' % (host, NONCE))
            return self._send(200, page, "text/html")
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode("utf-8", "replace")).items()}
        if self.path != "/wp-admin/admin-ajax.php" or MODE in ("noforum", "other"):
            return self._send(404, "Not found")
        referer = urlsplit(self.headers.get("Referer", "")).netloc
        if form.get("_wpfnonce") != NONCE or referer != (CANONICAL if MODE == "canonical" else self.headers.get("Host")):
            return self._send(403, "-1")
        match = SLEEP.search(form.get("href[locale]", ""))
        if match and MODE in ("vuln", "noreadme", "canonical"):
            time.sleep(int(match.group(1)))
        self._send(200, '{"success":false}', "application/json")



if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
