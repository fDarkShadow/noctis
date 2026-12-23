#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SEAWEEDFS_MODE", "patched")
VERSION = {"vuln": "4.23", "vuln_old": "3.97", "patched": "4.24"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def version_string(self):
        if MODE == "other":
            return "nginx"
        return "SeaweedFS Volume 30GB %s" % VERSION.get(MODE, "4.24")

    def do_GET(self):
        if self.path != "/status":
            self.send_error(404)
            return
        body = ('{"DiskStatuses":[],"Version":"30GB %s 73fc9e383","Volumes":null}' % VERSION.get(MODE, "4.23")).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
