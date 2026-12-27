#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ELEFORMS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", headers=None):
        body = body.encode()
        self.send_response(code)
        headers = headers or {}
        headers.setdefault("Content-Type", "text/html; charset=UTF-8")
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        page = "download_report" if MODE == "old" else "export_submission_data_csv"
        export = "page=" + page in self.path
        if MODE == "catchall":
            export = True
        if export and MODE in ("vuln", "old", "catchall"):
            self._send(200, "id,submitedOn\n", {
                "Content-Type": "application/octet-stream",
                "Content-Disposition": 'attachment; filename="db_element_form (27-12-2026) (20:26:47).csv";',
            })
        else:
            self._send(200, "<title>Lab</title>")

    do_HEAD = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
