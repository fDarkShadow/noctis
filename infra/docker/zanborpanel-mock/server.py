#!/usr/bin/env python3
"""ZanborPanel api/callback_zarinpal.php (CVE-2026-160554), backed by SQLite.

vuln: code is concatenated into the query, as in 2.5. patched: code is a bound
parameter. catchall: a page holding both invoice messages."""
import os
import sqlite3
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve   # provided by noctis/py-mock-base

MODE = os.environ.get("ZANBORPANEL_MODE", "patched")
USED = '<h2>این فاکتور قبلا در سیستم ثبت شده است ❌</h2>'
MISSING = '<h2>فاکتوری با این مشخصات یافت نشد ❌</h2>'
UNPAID = '<h2>فاکتور پرداخت نشده است ❌</h2>'


def factor(code):
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE factors(row INTEGER PRIMARY KEY, from_id, price, code, status)")
    db.execute("CREATE TABLE DUAL(x)")
    db.execute("INSERT INTO DUAL VALUES (1)")
    try:
        if MODE == "vuln":
            return db.execute("SELECT * FROM `factors` WHERE `code` = '%s'" % code).fetchone()
        return db.execute("SELECT * FROM `factors` WHERE `code` = ?", (code,)).fetchone()
    except sqlite3.Error:
        return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "catchall":
            return self._send(200, USED + MISSING)
        if url.path != "/api/callback_zarinpal.php":
            return self._send(404, "Not found")
        args = parse_qs(url.query)
        if not all(k in args for k in ("code", "price", "from_id")):
            return self._send(200, '{"status": false, "msg": "Some mandatory parameters have not been sent!"}')
        row = factor(args["code"][0])
        if row is None:
            return self._send(200, MISSING)
        self._send(200, USED if row[4] != "no" else UNPAID)

if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
