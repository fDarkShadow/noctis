#!/usr/bin/env python3
# Mock of the Weaver E-cology 10 Dubbo debug endpoint, CVE-2026-22679.
# ECOLOGY_MODE: vuln | patched (20260312 removes the endpoint) | echo (reflects the request)
# ECOLOGY_OS: linux | windows
# Also serves /weaver/ln.FileDownload (CVE-2021-48013).
import json
import re
from urllib.parse import parse_qs, urlsplit
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ECOLOGY_MODE", "patched")
OS = os.environ.get("ECOLOGY_OS", "linux")
PATH = "/papi/esearch/data/devops/dubboApi/debug/method"

class Base(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")

    def _404(self):
        self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")


WEB_XML = ('<?xml version="1.0"?><web-app><servlet-mapping><servlet-name>FileDownload</servlet-name>'
           '<url-pattern>/weaver/ln.FileDownload</url-pattern></servlet-mapping></web-app>')


class Handler(Base):
    def do_GET(self):
        # CVE-2021-48013: ECOLOGY_MODE vuln reads fpath; everywhere returns web.xml whatever the file.
        url = urlsplit(self.path)
        if url.path != "/weaver/ln.FileDownload":
            return self._404()
        fpath = parse_qs(url.query).get("fpath", [""])[0]
        if MODE == "everywhere" or (MODE == "vuln" and fpath == "../ecology/WEB-INF/web.xml"):
            return self._send(200, WEB_XML, "application/octet-stream")
        self._404()

    def do_POST(self):
        body = self._body()
        url = urlsplit(self.path)
        if url.path != PATH or MODE == "patched":
            return self._404()
        if MODE == "echo":
            return self._send(200, json.dumps({"request": self.path, "body": body}), "application/json")
        query = parse_qs(url.query)
        if (query.get("interfaceName") != ["cn.hutool.core.util.RuntimeUtil"]
                or query.get("methodName") != ["execForStr"]):
            return self._send(200, '{"status":false,"msg":"no such method"}', "application/json")
        cmd = json.loads(body)[0][0]
        pattern = r"expr (\d+) \+ (\d+)" if OS == "linux" else r"cmd /c set /a (\d+)\+(\d+)"
        m = re.fullmatch(pattern, cmd)
        out = "" if not m else "%d\n" % (int(m.group(1)) + int(m.group(2)))
        self._send(200, json.dumps({"status": True, "data": out}), "application/json;charset=UTF-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
