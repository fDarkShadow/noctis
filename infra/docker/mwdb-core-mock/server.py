#!/usr/bin/env python3
"""MWDB Core (CVE-2026-66723): vuln 2.18.0, vuln22 2.2.0, patched 2.19.0, other (not MWDB), catchall."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs, unquote
from mocklib import serve

MODE = os.environ.get("MWDB_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "catchall":
            self._send(404, "{\"message\":\"Unknown remote instance name ('%s')\"}" % u.path, "application/json")
        elif u.path == "/api/server" and MODE == "vuln22":
            self._send(200, '{"server_version":"2.2.0","is_authenticated":false,"is_maintenance_set":false,"is_registration_enabled":false,"remotes":[]}', "application/json")
        elif u.path == "/api/server":
            if MODE == "other":
                self._send(200, '{"server_version":"1.0"}', "application/json")
            else:
                ver = "2.18.0" if MODE == "vuln" else "2.19.0"
                self._send(200, '{"instance_name":"mwdb","is_authenticated":false,"is_registration_enabled":false,"server_version":"%s"}' % ver, "application/json")
        elif u.path.startswith("/api/remote/"):
            name = u.path.split("/")[3]
            if MODE in ("vuln", "vuln22", "other"):
                self._send(404, "{\"message\":\"Unknown remote instance name ('%s')\"}\n" % name, "application/json")
            else:
                self._send(401, '{"message":"Not authenticated."}\n', "application/json")
        else:
            self._send(404, '{"message":"Not found"}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
