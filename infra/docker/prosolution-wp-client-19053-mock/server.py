#!/usr/bin/env python3
# Mock of WordPress ProSolution WP Client job application jobID (CVE-2026-19053).
# PS19053_MODE: vuln (2.0.5) | patched (2.0.6) | no_recruitment (2.0.5, query not reached) |
#   slow_all (patched site where every application is slow) | other (no plugin)
# PS19053_DIR: WordPress URL prefix.
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve


class Base(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _404(self):
        self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")

MODE = os.environ.get("PS19053_MODE", "patched")
DIR = os.environ.get("PS19053_DIR", "")
VERSION = "2.0.6" if MODE in ("patched", "slow_all") else "2.0.5"
README = "=== ProSolution WP Client ===\nContributors: ProSolution\nStable tag: %s\n" % VERSION
NONCE = "a1b2c3d4e5"
FRONT = ('<script id="chosen-js-extra">var prosolObj = {"select_options":"Select"};</script>\n'
         '<script id="prosolwpclient-public-js-extra">\nvar prosolObj = {"ajaxurl":"x","nonce":"%s",'
         '"file":"File"};\n</script>') % NONCE


class Handler(Base):
    def do_GET(self):
        if MODE != "other" and self.path == DIR + "/wp-content/plugins/prosolution-wp-client/README.txt":
            return self._send(200, README, "text/plain")
        if MODE != "other" and self.path == DIR + "/prosolwpclientfrontend/":
            return self._send(200, FRONT)
        self._404()

    def do_POST(self):
        form = parse_qs(self._body())
        if MODE == "other" or self.path != DIR + "/wp-admin/admin-ajax.php":
            return self._send(400, "0")
        if form.get("action") != ["proSol_applicationSubmitProcess"] or form.get("security") != [NONCE]:
            return self._send(403, "-1")
        sleep = re.fullmatch(r"-1 UNION SELECT SLEEP\((\d+)\)", form.get("jobID", [""])[0])
        if MODE == "slow_all":
            time.sleep(5.2)
        elif MODE == "vuln" and sleep:
            time.sleep(min(int(sleep.group(1)), 6))
        self._send(200, '{"ok_to_process":0,"success":[],"error":{"lastname":{}}}', "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
