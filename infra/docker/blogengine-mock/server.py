#!/usr/bin/env python3
"""BlogEngine.NET mock — sioc.axd information disclosure (CVE-2013-6953).

Environment:
  BLOGENGINE_MODE   vuln | patched (default)
                      vuln:    sioc.axd returns the SIOC RDF document
                      patched: sioc.axd answers 404
  BLOGENGINE_DIR    install path ("" = web root, or "/blogengine")
  BLOGENGINE_PAGE   default | catchall
                      catchall: every .axd path returns the SIOC document
                      (control request must reject it)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("BLOGENGINE_MODE", "patched")
DIR = os.environ.get("BLOGENGINE_DIR", "").rstrip("/")
PAGE = os.environ.get("BLOGENGINE_PAGE", "default")

SIOC = (
    '<?xml version="1.0" encoding="utf-8"?>\n'
    '<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" '
    'xmlns:sioc="http://rdfs.org/sioc/ns#">\n'
    '<sioc:Site rdf:about="http://blog.example/"><sioc:name>Blog</sioc:name>'
    '<sioc:host_of rdf:resource="http://blog.example/#sioc_id=1"/></sioc:Site>\n'
    '<sioc:Usergroup rdf:about="http://blog.example/#users"><sioc:name>Users</sioc:name>'
    '<sioc:has_member rdf:resource="http://blog.example/author/admin"/>'
    '</sioc:Usergroup>\n</rdf:RDF>'
)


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
        path = self.path.split("?", 1)[0].lower()
        if path == DIR.lower() + "/":
            self._send(200, '<html><body><a href="http://www.dotnetblogengine.net">BlogEngine.NET</a></body></html>')
        elif path.startswith(DIR.lower() + "/") and path.endswith(".axd"):
            if path == DIR.lower() + "/sioc.axd" and MODE == "vuln":
                self._send(200, SIOC, "application/rdf+xml")
            elif PAGE == "catchall":
                self._send(200, SIOC, "application/rdf+xml")
            else:
                self._send(404, "<html><body><h1>Not Found</h1></body></html>")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
