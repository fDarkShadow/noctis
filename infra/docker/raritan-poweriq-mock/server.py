#!/usr/bin/env python3
"""Raritan Power IQ mock — CVE-2014-9095 (/license/records sort/dir SQL injection).

Emulates the unauthenticated license grid endpoint:
  POST /license/records  sort=<col>&dir=<ASC|DESC>  (X-Requested-With: XMLHttpRequest)
    → SELECT * FROM licenses ORDER BY <sort> <dir> LIMIT 25 OFFSET 0
      200 {"total":N,"rows":[...]} ; a PostgreSQL error → 500 Rails error page

POWERIQ_MODE:
  vuln      sort/dir reach the SQL text. The mock evaluates the boolean
            shapes the feed sends the way PostgreSQL 16 does:
              ORDER BY key  id,(SELECT (CASE WHEN (x=y) THEN 1 ELSE 1/(SELECT 0) END))
                → division by zero (500) when x != y AND the table has rows
                  (an ORDER BY key is never evaluated on an empty table)
              stacked       id;SELECT 1 FROM (SELECT (CASE WHEN (x=y) THEN 1 ELSE
                            1/(SELECT 0) END) AS c) x WHERE x.c=2--
                → 500 when x != y, whatever the row count; else no row
            Anything else that is not a plain column / direction is a syntax
            error → 500.
  patched   the fix: sort/dir are checked against a whitelist and fall back to
            id ASC — every request gets the grid (200)
  strict    not vulnerable, but rejects any non-whitelisted sort with a 500
            (strict input validation) — must stay clean
POWERIQ_ROWS: number of license rows (default 2; 0 = empty table, where only
the stacked shape can prove the injection).
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("POWERIQ_MODE", "patched")
ROWS = int(os.environ.get("POWERIQ_ROWS", "2"))

COLUMNS = {"id", "license_key", "feature", "created_at", "expiration"}
DIRS = {"ASC", "DESC"}
CASE = r"\(\s*(\d+)\s*=\s*(\d+)\s*\)\s+THEN\s+1\s+ELSE\s+1\s*/\s*\(\s*SELECT\s+0\s*\)\s+END"
ORDER_BOOL = re.compile(r"^id\s*,\s*\(\s*SELECT\s+\(\s*CASE\s+WHEN\s+" + CASE + r"\s*\)\s*\)$", re.I)
STACKED_BOOL = re.compile(r"^id\s*;\s*SELECT\s+1\s+FROM\s+\(\s*SELECT\s+\(\s*CASE\s+WHEN\s+" + CASE
                          + r"\s*\)\s+AS\s+c\s*\)\s*x\s+WHERE\s+x\.c\s*=\s*2\s*--", re.I)


class SQLError(Exception):
    pass


def rows():
    return [{"id": i, "license_key": "PIQ-%04d-XXXX" % i, "feature": "base",
             "expiration": None} for i in range(1, ROWS + 1)]


def query(sort, direction):
    """Return the grid rows or raise SQLError like PostgreSQL would."""
    if MODE == "patched":
        return rows()
    if sort in COLUMNS and direction.upper() in DIRS:
        return rows()
    if MODE != "vuln":
        raise SQLError("invalid sort")
    m = STACKED_BOOL.match(sort)
    if m:
        if m.group(1) != m.group(2):
            raise SQLError("division by zero")
        return []  # the stacked SELECT matches no row (x.c = 1)
    m = ORDER_BOOL.match(sort)
    if m and direction.upper() in DIRS:
        if m.group(1) != m.group(2) and ROWS > 0:
            raise SQLError("division by zero")
        return rows()
    raise SQLError("syntax error")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _records(self, params):
        sort = (params.get("sort") or ["id"])[0]
        direction = (params.get("dir") or ["ASC"])[0]
        try:
            data = query(sort, direction)
        except SQLError:
            return self._send(500, "<html><body><h1>We're sorry, but something went wrong.</h1></body></html>")
        return self._send(200, json.dumps({"total": ROWS, "rows": data}), "application/json; charset=utf-8")

    def do_GET(self):
        path = urlsplit(self.path).path
        if path in ("/", "/license"):
            return self._send(200, "<html><head><title>Power IQ</title></head><body>Raritan Power IQ</body></html>")
        return self._send(404, "Not Found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode("latin-1")
        if urlsplit(self.path).path != "/license/records":
            return self._send(404, "Not Found")
        self._records(parse_qs(body, keep_blank_values=True))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
