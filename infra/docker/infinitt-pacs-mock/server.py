#!/usr/bin/env python3
"""INFINITT PACS System Manager user lookup web service."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("INFINITT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html", headers=()):
        data = body.encode()
        self.send_response(code)
        for key, value in headers:
            self.send_header(key, value)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        record = ('<?xml version="1.0" encoding="utf-8"?><DataSet><diffgram><NewDataSet>'
                  '<web_user_login diffgr:id="web_user_login1"><USER_KEY>1</USER_KEY>'
                  '<USERID>admin</USERID><PASSWORD>MOCK</PASSWORD></web_user_login>'
                  '</NewDataSet></diffgram></DataSet>')
        prefix = "/webservices/WebUserLogin.asmx/GetUserInfoByUserID?userID="
        if MODE == "catchall":
            self._send(200, record, "text/xml")
        elif not self.path.startswith(prefix):
            self._send(404, "Not found")
        elif MODE == "vuln":
            found = self.path == prefix + "admin"
            self._send(200, record if found else "<DataSet><diffgram /></DataSet>", "text/xml")
        else:
            self._send(401, "Unauthorized")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
