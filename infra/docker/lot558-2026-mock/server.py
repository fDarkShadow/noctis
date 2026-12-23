#!/usr/bin/env python3
# Mock for CVE-2026-123419 (immonex Kickstart), -126752 (Dagu), -63189 (Dialoqbase) and -128662 (PHPGurukul ELMS).
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

VULN = os.environ.get("LOT558_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT558_PRODUCT", "dagu")
VARIANT = os.environ.get("LOT558_VARIANT", "")
PASSWD = "root:x:0:0:root:/root:/bin/bash\n"
DUMP = "".join("CREATE TABLE `%s` (\n  `id` int(11) NOT NULL\n);\n" % t for t in ("admin", "tblemployees", "tblleaves", "tblleavetype"))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        getattr(self, PRODUCT)()

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        getattr(self, PRODUCT)()

    def immonex(self):
        if self.path == "/wp-content/plugins/immonex-kickstart/readme.txt":
            name = "Another Plugin" if VARIANT == "other" else "immonex Kickstart"
            return self._send(200, "=== %s ===\nStable Tag: %s\n" % (name, "1.19.0" if VULN else "1.19.1"))
        self._send(404, "Not found")

    def dagu(self):
        if self.path == "/api/v2/health":
            version = "1.30.3-d1c0a0f" if VULN else "2.0.2"
            if VARIANT in ("auth", "old"):
                version = "1.30.3" if VARIANT == "auth" else "1.22.0"
            return self._send(200, '{"status":"healthy","uptime":8,"version":"%s"}' % version, "application/json")
        if self.path == "/api/v2/dag-runs" and self.command == "POST":
            if VARIANT == "auth" or (not VULN and VARIANT != "old"):
                return self._send(401, "")
            return self._send(400, '{"code":"bad_request","message":"spec is required"}', "application/json")
        self._send(404, "Not found")

    def dialoqbase(self):
        if VARIANT == "catchall" and self.path != "/":
            return self._send(200, PASSWD)
        if self.path == "/":
            title = "Another App" if VARIANT == "other" else "Dialoqbase"
            return self._send(200, "<!DOCTYPE html><html><head><title>%s</title></head></html>" % title, "text/html")
        if VULN and self.path.startswith("/api/v1/view/") and unquote(self.path).endswith("../etc/passwd"):
            return self._send(200, PASSWD)
        self._send(404, "Not Found")

    def phpgurukul(self):
        if VARIANT == "catchall":
            return self._send(200, DUMP)
        if VARIANT == "other" and self.path.endswith("elmsdb.sql"):
            return self._send(200, "CREATE TABLE `users` (`id` int);\n")
        wanted = "/elms/SQL%20File/elmsdb.sql" if VARIANT == "sqldir" else "/elms/elmsdb.sql"
        if VULN and self.path == wanted:
            return self._send(200, DUMP, "application/sql")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
