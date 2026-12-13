#!/usr/bin/env python3
"""Mock ManageEngine EventLog Analyzer — agentHandler table disclosure
(CVE-2014-6038 / CVE-2014-6039).

/agentHandler?mode=getTableData&table=<name> dumps a database table without
authentication on affected builds (7 – 9.9 build 9002).

Modes (EVENTLOG_MODE):
  vuln     — AaaPassword dumps with its column header (fake, non-secret rows);
             any other table name answers an empty table without that header.
  patched  — the servlet requires a session: 401 login-required for everything.
  catchall — every query (any table name) returns the AaaPassword-looking
             header, as a soft-404/echo server would; the random-table control
             must stop the finding.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("EVENTLOG_MODE", "patched")

DUMP = (
    "AaaPassword createdtime\tpassword_id\tpassword\tsalt\talgorithm\n"
    "1\t1409000000000\t1\tMOCKHASH-not-a-secret\tmocksalt\tMD5\n"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != "/agentHandler":
            self._send(404, "Not found")
            return
        if MODE == "patched":
            self._send(401, "Login required")
            return
        q = parse_qs(u.query)
        table = (q.get("table") or [""])[0]
        if q.get("mode") != ["getTableData"]:
            self._send(400, "bad mode")
        elif MODE == "catchall" or table == "AaaPassword":
            self._send(200, DUMP)
        else:
            self._send(200, "no such table\n")

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
