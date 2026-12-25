#!/usr/bin/env python3
"""QiHang Media Web Digital Signage mock (CVE-2020-36896/36897/36898/36899).

QIHANG_MODE: vuln, patched (QiHang with each flaw closed), echo (reflects the whole request on every path),
other (another web server answering 200 everywhere with its own page).
Uploaded .aspx files are not executed: the mock reads the two numbers of the check's script, prints their
product and deletes the file, as the real script does.
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("QIHANG_MODE", "patched")
FILES = {}
SOURCE = ('<%@ Page Language="C#" ValidateRequest="false" CodeBehind="QH.aspx.cs" '
          'Inherits="QiHang.Media.Web.QH" %>\n<html></html>\n')
USERS = ('<?xml version="1.0" encoding="utf-8"?>\n<Users>\n  <User id="1" account="admin" password="s3cret-mock" />\n'
         '  <User id="2" account="dev" password="s3cret-dev" />\n</Users>\n')


class Handler(BaseHTTPRequestHandler):
    server_version = "HowFor Web Server/5.6.0.0"
    sys_version = ""

    def version_string(self):
        return "nginx" if MODE == "other" else self.server_version

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _generic(self, raw=b""):
        if MODE == "echo":
            return self._send(200, "Request: %s %s\n%s" % (self.command, unquote(self.path), raw.decode("utf-8", "replace")))
        return self._send(200, "<html><head><title>Welcome</title></head></html>")

    def do_GET(self):
        if MODE in ("echo", "other"):
            return self._generic()
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == "/QH.aspx":
            if query.get("action") == ["download"]:
                name = query.get("fileName", [""])[0]
                if MODE == "vuln" and name == "./QH.aspx":
                    return self._send(200, SOURCE, "application/zip")
                return self._send(404 if MODE == "vuln" else 403, "no")
            return self._send(200, '<html><body><form method="post" action="./QH.aspx" id="form1"></form></body></html>')
        if url.path == "/xml/User/User.xml" and MODE == "vuln":
            return self._send(200, USERS, "text/xml")
        if url.path.startswith("/opt/resources/"):
            name = url.path.rsplit("/", 1)[1]
            content = FILES.get(name)
            if content is None:
                return self._send(404, "Not found")
            if name.endswith(".aspx"):
                nums = re.search(r"\((\d+)L \* (\d+)L\)", content)
                FILES.pop(name)
                return self._send(200, "NOCTIS%dEND" % (int(nums.group(1)) * int(nums.group(2))) if nums else "")
            return self._send(200, content, "text/plain")
        return self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE in ("echo", "other"):
            return self._generic(raw)
        if urlsplit(self.path).path != "/QH.aspx":
            return self._send(404, "Not found")
        if MODE != "vuln":
            return self._send(401, "Login required")
        if (self.headers.get("Content-Type") or "").startswith("multipart/form-data"):
            text = raw.decode("utf-8", "replace")
            found = re.search(r'name="fileToUpload"; filename="([\w.-]+)"\r\n[^\r]*\r\n\r\n(.*?)\r\n--noctis', text, re.S)
            if not found or 'name="action"\r\n\r\nupload' not in text:
                return self._send(400, "bad")
            FILES[found.group(1)] = found.group(2)
            return self._send(200, json.dumps({"first": True, "second": [found.group(1)]}))
        form = parse_qs(raw.decode("utf-8", "replace"))
        if form.get("action") == ["delete"]:
            for path in json.loads(form.get("data", ["[]"])[0]):
                FILES.pop(path.rsplit("/", 1)[1], None)
            return self._send(200, '{"first":true}')
        return self._send(400, "bad")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
