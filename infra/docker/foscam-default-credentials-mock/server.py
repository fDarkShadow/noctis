#!/usr/bin/env python3
"""Foscam IP camera CGIProxy mock. FC_MODE: vuln (admin/admin accepted), vuln_empty (admin with empty password
accepted), patched (refused), acceptall (every login accepted -> random-password control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("FC_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b""):
        self.send_response(code)
        self.send_header("Content-Type", "text/xml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != "/cgi-bin/CGIProxy.fcgi":
            return self._send(404, b"Not found")
        q = parse_qs(u.query, keep_blank_values=True)
        if (q.get("cmd") or [""])[0] != "logIn":
            return self._send(200, b"<CGI_Result><result>-1</result></CGI_Result>")
        user = (q.get("usr") or [""])[0]
        pw = (q.get("pwd") or [""])[0]
        ok = MODE == "acceptall" or (user == "admin" and ((MODE == "vuln" and pw == "admin") or (MODE == "vuln_empty" and pw == "")))
        r = 0 if ok else -2
        self._send(200, ("<CGI_Result><logInResult>%d</logInResult></CGI_Result>" % r).encode())


if __name__ == "__main__":
    serve(Handler, HTTPServer)
