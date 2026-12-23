#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

from urllib.parse import parse_qs

VULN = os.environ.get("AIWU_MODE", "patched") == "vuln"
# "other": a site where another handler reports its own error
OTHER = os.environ.get("MOCK_VARIANT") == "other"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(errors="replace"))
        if self.path.startswith("/?pl=waic&mod="):
            # CVE-2026-14526: 1.5.6 reaches the workflow nonce check, 1.5.8 refuses first
            if self.path != "/?pl=waic&mod=workflow&action=getJSON" or OTHER:
                self._send(200, "-1" if os.environ.get("MOCK_VARIANT") == "catch-all" else "<title>Home</title>", "text/html")
            elif VULN or os.environ.get("MOCK_VARIANT") == "catch-all":
                self._send(200, "-1", "text/html")
            else:
                self._send(403, "You have no permissions to view this page", "text/html")
        elif self.path != "/wp-admin/admin-ajax.php":
            self._send(404, "Not found")
        elif os.environ.get("MOCK_VARIANT") == "static-list" and form.get("action") == ["getListForTbl"]:
            self._send(200, '{"data":[{"id":"1"},{"id":"2"}],"recordsFiltered":2,"recordsTotal":2}', "application/json")
        elif OTHER:
            self._send(200, '{"success":false,"data":"Unknown id=999999999"}', "application/json")
        elif VULN and form.get("action") == ["getListForTbl"] and form.get("pl") == ["waic"]:
            # ORDER BY injection: the true condition sorts ascending, the false one descending
            ids = ["1", "2", "3", "11"]
            if "IF(1=2" in form.get("order[0][dir]", [""])[0]:
                ids.reverse()
            rows = ",".join('{"id":"%s","name":"flag","value":"0","flag":"0","timeout":"0"}' % i for i in ids)
            self._send(200, '{"code":0,"error":false,"errors":[],"messages":[],"html":"","data":[%s],'
                       '"recordsFiltered":4,"recordsTotal":4,"draw":0}' % rows, "application/json")
        elif VULN and form.get("action") == ["getCurrentTaskResults"] and form.get("pl") == ["waic"]:
            self._send(200, '{"code":0,"error":true,"errors":["Not fount task id=%s"],"messages":[],"html":"",'
                       '"data":[],"recordsFiltered":0,"recordsTotal":0,"draw":0,"task":false,"actions":false}'
                       % form["task_id"][0], "application/json")
        else:
            self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
