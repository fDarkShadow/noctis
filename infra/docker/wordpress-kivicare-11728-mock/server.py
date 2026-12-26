#!/usr/bin/env python3
"""KiviCare mock for CVE-2024-11728: vuln executes the SLEEP sent in visit_type[service_id]."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("KIVI_MODE", "patched")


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

    def _form(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        return {k: v[0] for k, v in parse_qs(raw).items()}

    def do_GET(self):
        if self.path == "/wp-content/plugins/kivicare-clinic-management-system/README.txt":
            tag = "3.6.4" if MODE == "vuln" else "3.6.5"
            return self._send(200, "KiviCare - Clinic & Patient Management System (EHR)\nContributors: iqonicdesign\n"
                                   "Stable tag: %s\n" % tag, "text/plain")
        if self.path == "/register-login/":
            return self._send(200, "<script>window.nonce = '1f2e3d4c5b';</script>")
        return self._send(404, "Not found")

    def do_POST(self):
        f = self._form()
        if self.path != "/wp-admin/admin-ajax.php" or f.get("route_name") != "tax_calculated_data":
            return self._send(400, "0")
        if f.get("_ajax_nonce") != "1f2e3d4c5b":
            return self._send(200, '{"status":false,"message":"Invalid nonce in request"}', "application/json")
        m = re.search(r"SLEEP\((\d+)\)", f.get("visit_type[service_id]", ""))
        if MODE == "vuln" and m:
            time.sleep(min(int(m.group(1)), 6))
        return self._send(200, '{"status":false,"message":"Please install kiviCare pro plugin","data":[],"total_tax":0}',
                          "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
