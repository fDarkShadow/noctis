#!/usr/bin/env python3
"""Eibiz i-Media Server (CVE-2020-36892): settings file and AMF gateway.

IMEDIA_MODE: vuln | patched (AMF gateway refuses anonymous clients) | other (BlazeDS gateway, not i-Media)
"""
import os
import re
from email.parser import BytesParser
from email.policy import HTTP
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve


class Base(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", "0")))

    def _multipart(self, body):
        msg = BytesParser(policy=HTTP).parsebytes(
            b"Content-Type: " + self.headers.get("Content-Type", "").encode() + b"\r\n\r\n" + body)
        fields, upload = {}, None
        for part in msg.iter_parts():
            if part.get_filename():
                upload = (part.get_filename(), part.get_payload(decode=True).decode())
            else:
                fields[part.get_param("name", header="content-disposition")] = part.get_content().strip()
        return fields, upload


def run(src):
    """What the test's PHP prints when the server runs it."""
    m = re.search(r"'NOCTIS'\.\((\d+)\*(\d+)\)\.'END'", src)
    return "NOCTIS%dEND" % (int(m[1]) * int(m[2])) if m else ""

MODE = os.environ.get("IMEDIA_MODE", "patched")


class Handler(Base):
    def do_GET(self):
        if self.path == "/config/SiteConfig.properties" and MODE != "other":
            return self._send(200, "server.mode=testing\nadmin.username=admin\ndb.PriDBName=imediadb\n"
                                   "account.RootPath=C:/iMediaServWeb/tomcat/webapps/ROOT/\n", "text/plain")
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        body = self._body()
        if self.path != "/messagebroker/amf":
            return self._send(404, "Not found", "text/plain")
        if MODE == "patched":
            return self._send(403, "Forbidden", "text/plain")
        if body != b"\x00\x03\x00\x00\x00\x00":
            return self._send(500, "unexpected AMF", "text/plain")
        self._send(200, body, "application/x-amf")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
