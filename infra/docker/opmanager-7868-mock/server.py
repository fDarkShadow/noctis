#!/usr/bin/env python3
"""ManageEngine OpManager mock — CVE-2014-7868 (APMBVHandler / DataComparisonServlet SQLi).

Emulates the two unauthenticated servlets of OpManager 11.3 / 11.4:
  POST /servlet/APMBVHandler           OPERATION_TYPE=Delete&OPM_BVNAME=<name>
       → DELETE FROM BVDetails WHERE BVNAME='<name>'  (name concatenated)
  POST /servlet/DataComparisonServlet  operation=compare&numPrimaryKey=N&query=<sql>
       → runs <sql> as-is

OPM_MODE:
  vuln     the input reaches the SQL text; a stacked PG_SLEEP(n)
           (OPM_DB=postgresql) or WAITFOR DELAY '0:0:n' (OPM_DB=mssql) delays
           the reply by n seconds, once per statement the name lands in
           (OPM_STMTS, default 1). A stacked SELECT makes the JDBC driver
           throw after the wait, so those replies say Result=Failure.
  patched  the SQL injection fix: the name is bound as a parameter and
           DataComparisonServlet refuses the request — nothing waits
  tarpit   not vulnerable, but every request mentioning SLEEP / WAITFOR is
           held for a constant 8 s (WAF / IPS tarpit) — must stay clean
OPM_SINK=dc: only DataComparisonServlet is vulnerable (APMBVHandler patched),
to exercise the second servlet on its own.
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("OPM_MODE", "patched")
DB = os.environ.get("OPM_DB", "postgresql")
SINK = os.environ.get("OPM_SINK", "both")
STMTS = int(os.environ.get("OPM_STMTS", "1"))

PG = re.compile(r";\s*SELECT\s+PG_SLEEP\s*\(\s*(\d+)\s*\)", re.I)
MS = re.compile(r";\s*WAITFOR\s+DELAY\s+'0:0:(\d+)'", re.I)


def run_sql(sql):
    """Wait like the configured database would on a stacked delay; True when
    one ran (a stacked SELECT then makes the JDBC driver throw)."""
    m = (PG if DB == "postgresql" else MS).search(sql)
    if m:
        time.sleep(min(int(m.group(1)), 15))
        return True
    return False


class Server(ThreadingMixIn, HTTPServer):
    daemon_threads = True


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain;charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _bv(self, params):
        op = (params.get("OPERATION_TYPE") or [""])[0]
        name = (params.get("OPM_BVNAME") or [""])[0]
        if op != "Delete":
            return self._send(200, "Result=Failure\n")
        if MODE == "tarpit" and re.search(r"sleep|waitfor", name, re.I):
            time.sleep(8)
        failed = False
        if MODE == "vuln" and SINK == "both":
            sql = "DELETE FROM BVDetails WHERE BVNAME='%s'" % name
            for _ in range(STMTS):
                failed = run_sql(sql) or failed
        # patched: PreparedStatement — the whole name is a literal value.
        body = "Action=BV_DELETED\nOPM_BVNAME=%s\nResult=%s\n" % (name, "Failure" if failed else "Success")
        return self._send(200, body)

    def _dc(self, params):
        op = (params.get("operation") or [""])[0]
        query = (params.get("query") or [""])[0]
        if MODE == "tarpit" and re.search(r"sleep|waitfor", query, re.I):
            time.sleep(8)
        if MODE != "vuln" or op != "compare":
            return self._send(403, "Access denied\n")
        run_sql(";" + query)
        return self._send(200, "<Result><Status>Success</Status></Result>\n", "text/xml")

    def _route(self, params):
        path = urlsplit(self.path).path
        if path == "/servlet/APMBVHandler":
            return self._bv(params)
        if path == "/servlet/DataComparisonServlet":
            return self._dc(params)
        return self._send(404, "Not Found")

    def do_GET(self):
        self._route(parse_qs(urlsplit(self.path).query, keep_blank_values=True))

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode("latin-1")
        params = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
        params.update(parse_qs(body, keep_blank_values=True))
        self._route(params)


if __name__ == "__main__":
    serve(Handler, Server)
