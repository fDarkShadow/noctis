#!/usr/bin/env python3
"""HotGo OpenAPI mock (CVE-2026-120447).

HOTGO_MODE: vuln (SendSmsReq accepts code) | vuln_old (same, schema of GoFrame 2.7.0 and older) | patched (field removed) | other (another GoFrame app
whose MobileLoginReq has a code field).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("HOTGO_MODE", "patched")


def field(text):
    if MODE == "vuln_old":
        return {"description": text, "format": "string", "properties": {}, "type": "string"}
    return {"description": text, "format": "string", "type": "string"}


def document():
    prefix = "demo" if MODE == "other" else "hotgo"
    send = {"event": field("event"), "mobile": field("mobile")}
    if MODE in ("vuln", "vuln_old", "other"):
        send["code"] = field("code")
    schemas = {
        prefix + ".api.admin.common.MobileLoginReq": {
            "properties": {"mobile": field("mobile"), "code": field("code")}, "type": "object"},
        prefix + ".api.admin.common.SendSmsReq": {"properties": send, "type": "object"},
        prefix + ".api.admin.common.SendSmsRes": {"properties": {}, "type": "object"},
        prefix + ".api.admin.common.SendTestSmsReq": {
            "properties": {"code": field("code")}, "type": "object"},
    }
    paths = {p: {"post": {}} for p in ("/admin/sms/send", "/admin/site/mobileLogin")}
    return json.dumps({"openapi": "3.0.0", "components": {"schemas": schemas}, "paths": paths},
                      separators=(",", ":"))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        code, body = (200, document()) if self.path == "/api.json" else (404, "Not Found")
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
