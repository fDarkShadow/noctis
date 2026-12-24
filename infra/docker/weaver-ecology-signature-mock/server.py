#!/usr/bin/env python3
"""Weaver E-cology SignatureDownLoad (CVE-2016-20097).

vuln: the path injected through markId is streamed back. patched: markId must be a number.
everywhere: every request is answered with a web.xml.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("ECOLOGY_MODE", "patched")
WEB_XML = ('<?xml version="1.0" encoding="UTF-8"?>\n<web-app version="2.4">\n <servlet-mapping>'
           "<servlet-name>x</servlet-name><url-pattern>/weaver/*</url-pattern></servlet-mapping>\n</web-app>\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        mark = parse_qs(url.query).get("markId", [""])[0]
        if MODE == "everywhere":
            self._send(200, WEB_XML)
        elif (MODE == "vuln" and url.path == "/weaver/weaver.file.SignatureDownLoad"
              and mark == "0 union select '../ecology/WEB-INF/web.xml'"):
            self._send(200, WEB_XML)
        else:
            self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
