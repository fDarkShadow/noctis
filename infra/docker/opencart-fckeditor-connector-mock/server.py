#!/usr/bin/env python3
"""OpenCart FCKeditor connector mock. OCF_MODE: vuln (connector answers GetFolders) | patched (404) | echo (every path
under the folder answers connector XML -> the absent-file control suppresses it). OCF_DIR: install folder (/opencart)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("OCF_MODE", "patched")
DIR = os.environ.get("OCF_DIR", "/opencart")
BASE = DIR + "/admin/view/javascript/fckeditor/editor/filemanager/connectors/php/"
XML = ('<?xml version="1.0" encoding="utf-8" ?><Connector command="GetFolders" resourceType="File">'
       '<CurrentFolder path="/" url="/image/data/" /><Folders><Folder name="demo" /></Folders></Connector>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path.split("?")[0]
        if MODE == "echo" and p.startswith(BASE):
            return self._send(200, XML, "text/xml")
        if MODE == "vuln" and p == BASE + "connector.php":
            return self._send(200, XML, "text/xml")
        self._send(404, "Not found")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
