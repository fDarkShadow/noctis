#!/usr/bin/env python3
"""Varnish/Nginx Proxy Caching mock for CVE-2025-62126.
Modes (VC_MODE): vuln and subdir (1.8.3, anonymous configuration archive), readme (1.8.3, request refused), patched
(later release), catchall (archive for any request, no readme), other (another plugin)."""
import io
import zipfile
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("VC_MODE", "patched")
PREFIX = "/wp" if MODE == "subdir" else ""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        length = int(self.headers.get("Content-Length") or 0)
        return parse_qs(self.rfile.read(length).decode("utf-8", "replace"))

    def do_GET(self):
        if self.path == PREFIX + "/wp-content/plugins/vcaching/readme.txt" and MODE != "catchall":
            title = "Other Cache" if MODE == "other" else "Varnish/Nginx Proxy Caching"
            version = "1.8.4" if MODE == "patched" else "1.8.3"
            self._send(200, "=== %s ===\nStable tag: %s\n" % (title, version))
        else:
            self._send(404, "Not found")

    def do_POST(self):
        form = self._form()
        wanted = form.get("option_page", [""])[0] == "varnish_caching_download"
        if self.path != PREFIX + "/wp-admin/admin-post.php":
            self._send(404, "Not found")
        elif MODE == "catchall" or (MODE in ("vuln", "subdir") and wanted):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
                for name in ("default.vcl", "conf/acl.vcl", "conf/backend.vcl", "lib/purge.vcl"):
                    archive.writestr(name, "# NOCTIS mock configuration\n")
            self._send(200, buf.getvalue(), "application/zip",
                       {"Content-Disposition": 'attachment; filename="varnish_v4_conf.zip"'})
        else:
            self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
