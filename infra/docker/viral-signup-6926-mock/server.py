#!/usr/bin/env python3
# Modes: vuln (injection + readme), patched (fixed release), version (vulnerable readme, probe refused),
# other (a different plugin's readme, probe echoes the request), mwp (Wow Viral Signups, same AJAX flaw).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("VS_MODE", "patched")
PAYLOAD = "-1 UNION SELECT 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,CONCAT(0x6e6f637469732d,1337*3),19,0x613a303a7b7d"
README = "/wp-content/plugins/viral-signup/README.txt"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "mwp" and self.path == "/wp-content/plugins/mwp-viral-signup/Readme.txt":
            self._send(200, "=== Wow Viral Signups ===\nStable tag: 2.1\n")
            return
        if MODE == "mwp":
            self._send(404, "Not found")
            return
        if self.path != README:
            self._send(404, "Not found")
            return
        name = "Another Plugin" if MODE == "other" else "Viral Signup - limited opt-in with viral refferal sharing"
        ver = "2.2" if MODE == "patched" else "2.1"
        self._send(200, "=== %s ===\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* release\n" % (name, ver, ver))

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")
        if MODE == "other":
            self._send(200, data)
            return
        q = parse_qs(data)
        if MODE in ("vuln", "mwp") and self.path == "/wp-admin/admin-ajax.php" and q.get("action") == ["wow_signup_send_free"] and q.get("idsignup") == [PAYLOAD]:
            self._send(200, '{"expect":"15","status":"OK","facebook_des":"noctis-4011"}', "application/json")
        else:
            self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
