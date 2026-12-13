#!/usr/bin/env python3
"""FCKeditor connector mock. FCK_MODE: vuln (the connector at FCK_PATH answers GetFolders) | patched (404) | echo (every path
under /fckeditor/ answers connector XML -> the absent-file control suppresses it).
FCK_PATH: connector path (default /fckeditor/editor/filemanager/connectors/php/connector.php)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("FCK_MODE", "patched")
PATH = os.environ.get("FCK_PATH", "/fckeditor/editor/filemanager/connectors/php/connector.php")
XML = ('<?xml version="1.0" encoding="utf-8" ?><Connector command="GetFolders" resourceType="File">'
       '<CurrentFolder path="/" url="/UserFiles/File/" /><Folders /></Connector>')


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
        if MODE == "echo" and p.startswith("/fckeditor/"):
            return self._send(200, XML, "text/xml")
        if MODE == "vuln" and p == PATH:
            return self._send(200, XML, "text/xml")
        self._send(404, "Not found")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
