#!/usr/bin/env python3
"""WordPress with the ZoomSounds plugin. ZS_MODE: vuln, patched (later release, download refused), subdir,
home (no readme, plugin linked from the home page), homesub (same, WordPress under /site), noread (old readme, download refused),
catchall (every page holds a passwd line), other (another plugin)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("ZS_MODE") or "patched"
PASSWD = "root:x:0:0:root:/root:/bin/bash\n"
ASSET = "/wp-content/plugins/dzs-zoomsounds/audioplayer/audioplayer.js"


class Handler(BaseHTTPRequestHandler):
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
        query = parse_qs(url.query)
        if MODE == "homesub" and url.path == "/":
            return self._send(200, f'<script src="http://wp.example/site{ASSET}"></script>')
        prefix = {"subdir": "/blog", "homesub": "/site"}.get(MODE, "")
        if not url.path.startswith(prefix + "/"):
            return self._send(404, "Not found")
        path = url.path[len(prefix):]
        readme_mode = MODE not in ("home", "homesub", "other", "catchall")
        if path == "/wp-content/plugins/dzs-zoomsounds/readme.txt" and readme_mode:
            tag = "6.92" if MODE == "patched" else "6.91"
            return self._send(200, f"=== ZoomSounds - WordPress Wave Audio Player ===\nStable tag: {tag}\n", "text/plain")
        if path != "/":
            return self._send(404, "Not found")
        if MODE == "catchall":
            return self._send(200, PASSWD + ASSET, "text/plain")
        if query.get("action") == ["dzsap_download"] and MODE in ("vuln", "subdir", "home", "homesub"):
            if query.get("link", [""])[0].endswith("../etc/passwd"):
                return self._send(200, PASSWD, "application/octet-stream")
            return self._send(200, "")
        if MODE == "other":
            return self._send(200, '<script src="/wp-content/plugins/zoom-player/a.js"></script>')
        return self._send(200, f'<script src="{prefix}{ASSET}"></script>')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
