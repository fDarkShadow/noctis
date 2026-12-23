#!/usr/bin/env python3
import json
import os
import re
import time
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

# MODE: vuln | patched (parameterised) | slow (every answer takes 7 s) | other
MODE = os.environ.get("PINGSHENG_MODE", "patched")
XML = ('<?xml version="1.0" encoding="utf-8"?>\n<ResultInfo xmlns="http://tempuri.org/">'
       '<Result>false</Result><Message>no records</Message></ResultInfo>')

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
        path = urlsplit(self.path).path
        if MODE == "other" or path != "/WebServices/SIMMaintainService.asmx/GetAllRechargeRecordsBySIMCardId":
            return self._send(404, "Not found")
        if MODE == "slow":
            time.sleep(7)
        value = parse_qs(body, keep_blank_values=True).get("simcardId", [""])[0]
        m = re.fullmatch(r"';WAITFOR DELAY '0:0:(\d+)'--", value)
        if m and MODE == "vuln":
            time.sleep(min(int(m.group(1)), 10))
        self._send(200, XML, "text/xml; charset=utf-8")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
