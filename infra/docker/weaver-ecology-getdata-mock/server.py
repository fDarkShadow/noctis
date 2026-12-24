#!/usr/bin/env python3
"""Weaver E-cology getdata.jsp mock (CVE-2025-34038).

ECOLOGY_MODE: vuln (SQL Server), oracle (needs FROM dual), patched, echo (reflects the sql parameter).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("ECOLOGY_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path != "/js/hrm/getdata.jsp" or query.get("cmd") != ["getSelectAllId"]:
            return self._send(404, "Not found")
        sql = query.get("sql", [""])[0]
        if MODE == "echo":
            return self._send(200, "bad request: " + sql.replace("<", "&lt;"))
        dual = " from dual" if MODE == "oracle" else ""
        match = re.fullmatch(r"select (\d+)\*(\d+) as id" + dual, sql)
        if MODE in ("vuln", "oracle") and match:
            return self._send(200, f"\r\n\r\n{int(match[1]) * int(match[2])}\r\n")
        if MODE == "patched":
            return self._send(403, "Forbidden")
        self._send(200, "\r\n\r\n")

    def do_HEAD(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
