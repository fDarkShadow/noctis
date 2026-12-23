#!/usr/bin/env python3
"""Mock of the Paisa ledger editor (CVE-2026-116067).

PAISA_MODE: vuln (0.7.7, absolute journal path), patched (0.7.8), vuln_relative and
patched_relative (relative journal path: version only), vuln_macos (password file with leading comment lines), catchall (returns a password file to every
POST), other (another product)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("PAISA_MODE", "patched")

PASSWD = "root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/:/sbin/nologin\n"
if MODE == "vuln_macos":  # macOS password files start with comment lines
    PASSWD = "##\n# User Database\n# \"Open Directory\"\n##\nroot:*:0:0:System Administrator:/var/root:/bin/sh\n"
FIXED = MODE.startswith("patched")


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

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, separators=(",", ":")), "application/json")

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "other":
            return self._send(200, "<html><body>Welcome</body></html>")
        if path == "/api/config":
            journal = "main.ledger" if MODE.endswith("_relative") else "/root/Documents/paisa/main.ledger"
            return self._json(200, {"accounts": [], "config": {"journal_path": journal, "db_path": "paisa.db",
                                                              "ledger_cli": "ledger"}})
        if path == "/":
            return self._send(200, '<html><head><title>Paisa</title></head><body><script>'
                                   'import("./_app/immutable/entry/app.8050Dsr9.js")</script></body></html>')
        if path == "/_app/immutable/entry/app.8050Dsr9.js":
            return self._send(200, ','.join('()=>import("../nodes/%d.AbC_%d.js")' % (i, i) for i in range(4)),
                              "text/javascript")
        if path.startswith("/_app/immutable/nodes/"):
            if path == "/_app/immutable/nodes/2.AbC_2.js":
                return self._send(200, 'let y="Paisa",p="Version: <b>%s</b>";' % ("0.7.8" if FIXED else "0.7.7"),
                                  "text/javascript")
            return self._send(200, "export default 1;", "text/javascript")
        return self._send(404, "Not found")

    def do_POST(self):
        body = self._body()
        path = urlsplit(self.path).path
        leaked = {"file": {"name": "../etc/passwd", "content": PASSWD}}
        if MODE == "catchall":
            return self._json(200, leaked)
        if MODE == "other" or path != "/api/editor/file":
            return self._send(404, "Not found")
        try:
            name = json.loads(body)["name"]
        except (ValueError, KeyError, TypeError):
            return self._json(400, {"error": "unexpected EOF"})
        if "../" in name and name.endswith("etc/passwd"):
            if FIXED:
                return self._json(200, {"message": "Invalid file name"})
            return self._json(200, leaked)
        return self._json(200, {"message": "Invalid file name"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
