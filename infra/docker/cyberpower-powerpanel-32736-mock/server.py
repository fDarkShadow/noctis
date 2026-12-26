#!/usr/bin/env python3
import json
import os
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("POWERPANEL_32736_MODE", "patched")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items(): self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    # vuln: the uid value reaches SQLite (a real UNION is evaluated). patched: bound as a parameter.
    # echo: reflects the request in the answer (must not be reported).
    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != "/api/v1/confup":
            return self._send(404, "Not found")
        uid = parse_qs(u.query, keep_blank_values=True).get("uid", [""])[0]
        if MODE == "echo":
            return self._send(200, json.dumps({"status": "finished", "results": [{"code": uid}]}), "application/json")
        db = sqlite3.connect(":memory:")
        db.execute("create table t (uaction, ip, mac, ts, reasoningcode, ucid)")
        cols = "select uaction, ip, mac, ts, reasoningcode from t where ucid = "
        try:
            if MODE == "vuln":
                rows = db.execute(cols + "'%s';" % uid).fetchall()
            else:
                rows = db.execute(cols + "?", (uid,)).fetchall()
        except (sqlite3.Error, sqlite3.Warning):
            return self._send(500, '{"status":"error"}', "application/json")
        res = [dict(zip(("action", "ip", "mac", "ts", "code"), map(str, r))) for r in rows]
        self._send(200, json.dumps({"status": "finished", "results": res}, separators=(",", ":")), "application/json")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
