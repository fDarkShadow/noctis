#!/usr/bin/env python3
"""Mock: FTP/SFTP client config files in the web root.

CFG_MODE
  vuln     /sftp-config.json holds the Sublime SFTP keys; every other path is 404
  vuln_xml /recentservers.xml holds FileZilla entries
  patched  every path is 404
  blanket  every path answers 200 with the sftp-config content (the absent-directory control must catch it)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CFG_MODE", "patched")
SFTP = '{\n    // The tab key will cycle through the settings when first created\n    "type": "sftp",\n    "host": "example.invalid",\n    "user": "deploy",\n    "username": "deploy",\n    "password": "not-a-real-secret",\n}\n'
FZ = '<?xml version="1.0"?>\n<FileZilla3>\n<RecentServers>\n<Server>\n<Host>example.invalid</Host>\n<User>deploy</User>\n<Pass>not-a-real-secret</Pass>\n</Server>\n</RecentServers>\n</FileZilla3>\n'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        if MODE == "blanket":
            return self._send(200, SFTP)
        if MODE == "vuln" and self.path == "/sftp-config.json":
            return self._send(200, SFTP)
        if MODE == "vuln_xml" and self.path == "/recentservers.xml":
            return self._send(200, FZ)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
