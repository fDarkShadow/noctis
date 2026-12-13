#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

# HPC_MODE: vuln (contacts served), patched (401), catchall (every path returns the contacts document)
MODE = os.environ.get("HPC_MODE", "patched")
DOC = ('<?xml version="1.0" encoding="UTF-8"?><emaildyn:EmailContacts xmlns:dd="http://www.hp.com/schemas/imaging/con/dictionaries/1.0/" '
       'xmlns:emaildyn="http://www.hp.com/schemas/imaging/con/ledm/emailservicedyn/2009/06/05"><emaildyn:Contact/></emaildyn:EmailContacts>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/xml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = urlsplit(self.path).path
        if MODE == "catchall":
            return self._send(200, DOC)
        if p == "/DevMgmt/Email/Contacts":
            return self._send(200, DOC) if MODE == "vuln" else self._send(401, "Unauthorized")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
