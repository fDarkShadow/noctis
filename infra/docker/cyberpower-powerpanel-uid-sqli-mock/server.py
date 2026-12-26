#!/usr/bin/env python3
# Mock of the CyberPower PowerPanel Enterprise uid SQL injections (CVE-2024-32737/8/9).
# PP_MODE: vuln (uid concatenated into a real in-memory SQLite query), patched (bound parameter), reflect (200 JSON
# that echoes the whole request target), other (not PowerPanel: HTML page for everything).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import sqlite3
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("PP_MODE", "patched")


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
        uid = q.get("uid", [""])[0]
        mode = q.get("mode", [""])[0]
        if MODE == "other":
            return self._send(200, "<html><body>Welcome</body></html>")
        if MODE == "reflect":
            return self._send(200, json.dumps({"status": "finished", "result": self.path}), "application/json")
        if parts.path not in ("/api/v1/confup", "/api/v1/ndconfig"):
            return self._send(404, "Not found")
        db = sqlite3.connect(":memory:")
        db.execute("CREATE TABLE t(a, b, c, d, contract_uuid)")
        sql = "SELECT a, b, c, d FROM t WHERE contract_uuid = "
        try:
            if MODE == "vuln":
                rows = db.execute(sql + "'%s'" % uid).fetchall()
            else:
                rows = db.execute(sql + "?", (uid,)).fetchall()
        except sqlite3.Error:
            rows = []
        if parts.path == "/api/v1/confup":
            r = rows[0] if rows else (0, 0, 0, "")
            body = {"status": "finished", "result": dict(zip(("processing", "success", "failed", "modifiedtime"), r))}
        elif mode == "lean":
            keys = ("processing", "success", "failed", "modifiedtime")
            body = {"status": "finished", "results": [dict(zip(keys, r)) for r in rows]}
        else:
            keys = ("action", "ip", "ts", "code")
            body = {"status": "finished", "results": [dict(zip(keys, r)) for r in rows]}
        self._send(200, json.dumps(body, separators=(",", ":")), "application/json")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
