#!/usr/bin/env python3
"""Mock for the lot 688 SQL injection and disclosure feeds (CVE-2019-25755/25756/25762/25776/25778).

LOT_MODE  vuln     each endpoint behaves like the flawed product (digest or product computed here)
          patched  same endpoints, input rejected or login required
          catchall serves the same author list on every address: must stay clean
          echo     catch-all server that reflects the request: must stay clean
"""
import hashlib
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT_MODE", "patched")


def md5(n):
    return hashlib.md5(n.encode()).hexdigest()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _handle(self, form):
        url = urlsplit(self.path)
        path, query = url.path, url.query
        q = {k: v[0] for k, v in parse_qs(query).items()}
        vuln = MODE == "vuln"
        if MODE == "echo":
            return self._send(200, "<p>you asked %s %s</p>" % (unquote(self.path), unquote(form)))
        if MODE == "catchall":
            row = {"id": "1", "author_name": "Mock User", "author_email": "user@example.invalid"}
            return self._send(200, json.dumps([row]), "application/json")
        if path.endswith("/index.php") and q.get("option") == "com_vreview" and q.get("task") == "editReview":
            cm = parse_qs(form).get("cmId", [""])[0]
            m = re.match(r"^0 UNION SELECT MD5\((\d+)\)-- -$", cm)
            if vuln and m and self.command == "POST":
                return self._send(200, "<textarea name=comment>%s</textarea>" % md5(m.group(1)))
            return self._send(200, "<textarea name=comment></textarea>")
        if path.endswith("/vaccount-dashboard/expense"):
            m = re.match(r"^18 AND EXTRACTVALUE\(22,CONCAT\(0x5c,MD5\((\d+)\)\)\)-- -$", q.get("vid", ""))
            if vuln and m:
                return self._send(500, "<h1>500</h1> XPATH syntax error: '\\%s'" % md5(m.group(1))[:28])
            return self._send(200, "<h1>Expense</h1>")
        if path.endswith("/index.php") and q.get("option") == "com_jpprojects" and q.get("format") == "json":
            if vuln:
                rows = [{"id": "1", "title": "Demo", "author_name": "Mock User", "author_email": "user@example.invalid"}]
            else:
                rows = [{"id": "1", "title": "Demo", "author_name": "Mock User"}]
            return self._send(200, json.dumps(rows), "application/json")
        if path == "/mobile/plugin/SyncUserInfo.jsp":
            m = re.search(r"userIdentifiers=-1\)union\(select\(3\),(?:null,){5}str\((\d+)\*(\d+)\),null$", query)
            if vuln and m:
                return self._send(200, '[{"id":"3","departmentid":"%d"}]' % (int(m.group(1)) * int(m.group(2))))
            return self._send(200, "[]")
        if path.endswith("/comment/api/index.php"):
            m = re.search(r"extractvalue\(1, concat_ws\(0x20, 0x5c,\(select md5\((\d+)\)\)\)\),@`'`$", unquote(query))
            if vuln and m:
                msg = ("\\ " + md5(m.group(1)))[:29]
                return self._send(200, "Error sql: XPATH syntax error: '%s'" % msg)
            return self._send(200, '{"status":0}')
        self._send(404, "Not found", "text/plain")

    def do_GET(self):
        self._handle("")

    def do_POST(self):
        self._handle(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
