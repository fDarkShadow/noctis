#!/usr/bin/env python3
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("ZDFLV_MODE", "patched")


def fetch(url, data=None):
    try:
        with urllib.request.urlopen(url, data=data, timeout=5) as r:
            return r.read()
    except Exception:
        return b""

KERNEL = "Linux version 6.1.0-18-amd64 (debian-kernel@lists.debian.org) #1 SMP\n"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    # vuln: plugin with a working proxy script; restricted: script runs but file:// is refused; source: PHP short
    # tags off, the script is served as text; catchall: kernel banner for any address; patched: plugin removed
    # but readme left behind; other: WordPress without the plugin
    def do_GET(self):
        u = urlsplit(self.path)
        base = "/wp-content/plugins/zd-youtube-flv-player/"
        if u.path == base + "readme.txt" and MODE != "other":
            return self._send(200, "=== ZD YouTube FLV Player ===\nStable tag: trunk\n", "text/plain")
        if u.path == base + "fl_youTubeProxy.php" and MODE not in ("other", "patched"):
            url = parse_qs(u.query).get("image", [""])[0]
            if MODE == "source":
                return self._send(200, "<?\nif (isset($_GET['image'])) { $ch = curl_init(); }\n?>", "text/plain")
            if MODE == "catchall":
                return self._send(200, KERNEL, "image/jpeg")
            body = b""
            if MODE == "vuln" and url == "file:///proc/version":
                body = KERNEL.encode()
            elif url.startswith("http"):
                body = fetch(url)
            return self._send(200, body, "image/jpeg")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
