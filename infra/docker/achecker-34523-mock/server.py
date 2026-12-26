#!/usr/bin/env python3
# Mock of AChecker checker/download.php (CVE-2024-34523), installed under /AChecker in /var/www/html/AChecker.
# ACHECKER_MODE: vuln (1.5: the path must contain the export folder; a malformed path prints the install folder),
# quiet (same, errors hidden), legacy (1.3: no check), patched (files outside the export folder refused),
# passwdall (the root line for every download: the control request must stop it), other (not AChecker).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("ACHECKER_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        q = parse_qs(parts.query, keep_blank_values=True)
        root = "/var/www/html/AChecker"
        export = root + "/temp/exportRpt/"
        passwd = "root:x:0:0:root:/root:/bin/bash\n"
        if parts.path == "/AChecker/checker/index.php":
            if MODE == "other":
                return self._send(200, "<html><body>Check Accessibility</body></html>")
            return self._send(200, '<html><head><title> : Web Accessibility Checker</title><meta name="Generator" '
                                   'content="AChecker - Copyright 2009 by ATRC" /></head><body>'
                                   '<legend>Check Accessibility By:</legend></body></html>')
        if parts.path != "/AChecker/checker/download.php":
            return self._send(404, "Not found")
        if "path[]" in q:
            if MODE == "quiet":
                return self._send(200, "nothing to download")
            return self._send(200, "<b>Warning</b>:  preg_match() expects parameter 2 to be string, array given in "
                                   "<b>%s/checker/download.php</b> on line <b>22</b><br />" % root)
        path = q.get("path", [""])[0]
        target = path.split("/resource=", 1)[1] if path.startswith("php://filter/") else path
        is_passwd = target.endswith("etc/passwd")
        if MODE == "passwdall":
            return self._send(200, passwd, "application/force-download")
        if MODE in ("vuln", "quiet", "other") and export not in path:
            return self._send(200, "nothing to download")
        if MODE == "patched":
            return self._send(200, "nothing to download")
        self._send(200, passwd if is_passwd else "", "application/force-download")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
