#!/usr/bin/env python3
"""WordPress + MIPL WC Multisite Sync mock for CVE-2024-12152.
MIPL_MODE: vuln (1.1.4) | patched (1.1.7) | listed (1.1.5 as published: nothing is sent) | everywhere (passwd on any
request) | other."""
import json
import os
import time
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("MIPL_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        version = {"vuln": "1.1.4", "listed": "1.1.5"}.get(MODE, "1.1.7")
        passwd = "root:x:0:0:root:/root:/bin/bash\n"
        if MODE == "everywhere":
            return self._send(200, passwd, "application/csv", {"Content-Disposition": "attachment; filename=x"})
        if MODE == "other":
            return self._send(200, "<html><title>Some site</title></html>")
        if url.path == "/wp-content/plugins/mipl-wc-multisite-sync/readme.txt":
            return self._send(200, "=== MIPL WC Multisite Sync ===\nStable tag: %s\n" % version, "text/plain")
        q = parse_qs(url.query)
        if url.path != "/wp-admin/admin-post.php" or q.get("miaction") != ["mipl_wc_sync_download_log"]:
            return self._send(404, "Not found")
        if MODE != "vuln":
            return self._send(200, "")
        name = q.get("download_log", [""])[0]
        body = passwd if name.endswith("/etc/passwd") else ""
        self._send(200, body, "application/csv", {"Content-Description": "File Transfer",
                                                  "Content-Disposition": "attachment; filename=" + name})


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)  # HTTP:80 + HTTPS:443
