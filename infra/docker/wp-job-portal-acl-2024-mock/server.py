#!/usr/bin/env python3
"""WP Job Portal mock (CVE-2024-11712, CVE-2024-11715). MODE: vuln, patched, other (not the product),
catchall (every other request answers an empty 200),
inactive (old readme, the plugin does not run), guarded (old readme, checks in place)."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WPJPACL_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", headers=()):
        body = body.encode()
        self.send_response(code)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/wp-content/plugins/wp-job-portal/readme.txt":
            name = "Some Other Plugin" if MODE == "other" else "WP Job Portal - A Complete Recruitment System"
            version = "2.2.2" if MODE in ("vuln", "other", "inactive", "guarded") else "2.2.3"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, version))
        if MODE == "catchall":
            return self._send(200)
        query = parse_qs(url.query)
        task = query.get("task", [""])[0]
        if MODE == "inactive" or url.path != "/" or query.get("action") != ["wpjobportaltask"]:
            return self._send(200, "<html><body>Home</body></html>")
        if task not in ("getresumefiledownloadbyid", "assignuserrole"):
            return self._send(404, "Not found")
        if MODE in ("patched", "guarded"):
            return self._send(200, "Security check Failed")
        if task == "getresumefiledownloadbyid":
            return self._send(200)
        host = self.headers.get("Host", "localhost")
        target = "http://%s/wp-admin/admin.php?page=wpjobportal_user&wpjobportallt=users" % host
        return self._send(302, headers=[("Location", target)])


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
