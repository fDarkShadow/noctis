#!/usr/bin/env python3
"""Apache Tomcat DefaultServlet with readonly=false (CVE-2025-24813).

Both modes accept PUT / DELETE like a writable DefaultServlet. A partial PUT
(Content-Range) is staged in a temp file, as DefaultServlet.executePartialPut
does:
  vuln    — 9.0.98: temp file named after the path ('/' -> '.'), reused by the
            next partial PUT to the same path and never deleted;
  patched — 9.0.99: a fresh temp file per request, deleted afterwards.
Real Tomcat answers 201 (new) / 204 (replaced) with an empty body.
"""
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("TOMCAT_MODE", "patched") == "vuln"

LOCK = threading.Lock()
RESOURCES = {}   # path -> bytes (the webapp's files)
TEMP_DIR = {}    # temp file name -> bytearray (Tomcat's work directory)
RANGE_RE = re.compile(r"^bytes (\d+)-(\d+)/(\d+)$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body=b"", ct="text/html;charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        if body:
            self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _path(self):
        return self.path.split("?", 1)[0]

    def do_GET(self):
        path = self._path()
        with LOCK:
            data = RESOURCES.get(path)
        if data is not None:
            self._send(200, data, "text/plain")
        elif path == "/":
            self._send(200, "<html><body><h1>Apache Tomcat</h1></body></html>")
        else:
            self._send(404, "<html><body><h1>HTTP Status 404 – Not Found</h1></body></html>")

    def do_PUT(self):
        path = self._path()
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length) if length > 0 else b""
        crange = self.headers.get("Content-Range")
        with LOCK:
            existed = path in RESOURCES
            if crange is None:
                RESOURCES[path] = body
            else:
                m = RANGE_RE.match(crange.strip())
                if not m:
                    self._send(400, "<html><body><h1>HTTP Status 400 – Bad Request</h1></body></html>")
                    return
                start, total = int(m.group(1)), int(m.group(3))
                if VULN_MODE:
                    name = path.replace("/", ".")
                    temp = TEMP_DIR.setdefault(name, bytearray())
                else:
                    temp = bytearray()
                old = RESOURCES.get(path)
                if old is not None:
                    temp[0:len(old)] = old
                # RandomAccessFile.setLength(total), seek(start), write(body)
                if len(temp) < total:
                    temp.extend(b"\0" * (total - len(temp)))
                else:
                    del temp[total:]
                end = start + len(body)
                if len(temp) < end:
                    temp.extend(b"\0" * (end - len(temp)))
                temp[start:end] = body
                RESOURCES[path] = bytes(temp)
        self._send(204 if existed else 201)

    def do_DELETE(self):
        path = self._path()
        with LOCK:
            found = RESOURCES.pop(path, None) is not None
        if found:
            self._send(204)
        else:
            self._send(404, "<html><body><h1>HTTP Status 404 – Not Found</h1></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
