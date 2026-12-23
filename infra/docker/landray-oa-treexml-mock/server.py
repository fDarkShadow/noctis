#!/usr/bin/env python3
import json
import os
import re
import time
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve
import urllib.request

# MODE: vuln | patched (login page) | echo (same answer for any bean) | other
MODE = os.environ.get("LANDRAY_MODE", "patched")


def rest(message):
    return ('<?xml version="1.0" encoding="UTF-8"?>\n<RestResponse><success>true</success><data>'
            '<message>%s</message><confirm>%s</confirm><success>0</success></data><msg/><code/></RestResponse>'
            % (message, message))


EMPTY = "公式运行时返回了空值，所以无法校验返回值类型。"

class Base(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0) or 0)).decode("latin-1")


class Handler(Base):
    def do_POST(self):
        body = self._body()
        if MODE == "other" or urlsplit(self.path).path != "/data/sys-common/treexml.tmpl":
            return self._send(404, "Not found")
        if MODE == "patched":
            return self._send(302, "", headers=[("Location", "/login.jsp")])
        form = parse_qs(body, keep_blank_values=True)
        bean = form.get("s_bean", [""])[0]
        script = form.get("script", [""])[0]
        if MODE == "vuln" and bean != "ruleFormulaValidate":
            return self._send(200, rest("No bean named %s" % bean.replace("<", "")), "text/xml; charset=utf-8")
        m = re.fullmatch(r'new java\.net\.URL\("(http://[^"]+)"\)\.openStream\(\);', script)
        if m and MODE == "vuln":
            try:
                urllib.request.urlopen(m.group(1), timeout=5).read()
            except OSError:
                pass
        self._send(200, rest(EMPTY), "text/xml; charset=utf-8")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
