#!/usr/bin/env python3
"""Mock of kkFileView's release page, file list and folder creation (CVE-2026-95140).

KKFILEVIEW_MODE: vuln (5.0.2, uploads enabled), vuln_nodemo (5.0.2, upload directory not created yet),
disabled (5.0.2, uploads disabled), patched (5.0.3, uploads enabled), patched_nodemo.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("KKFILEVIEW_MODE", "patched")
VERSION = "5.0.3" if MODE.startswith("patched") else "5.0.2"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html;charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj):
        self._send(200, json.dumps(obj, ensure_ascii=False, separators=(",", ":")), "application/json")

    def _result(self, code, msg):
        self._json({"code": code, "msg": msg, "content": None, "failure": code != 0, "success": code == 0})

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/record":
            self._send(200, "<title>kkFileView 版本记录</title>\n<span class=\"tag highlight\">最新版本 v%s</span>" % VERSION)
        elif path == "/index":
            form = "" if MODE == "disabled" else "<form enctype=\"multipart/form-data\" id=\"fileUpload\"></form>"
            self._send(200, "<title>kkFileView 演示页</title>\n" + form)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if self.path == "/listFiles":
            if MODE.endswith("_nodemo"):
                self._json({"total": 0, "data": []})
            else:
                self._json({"total": 0, "data": [], "size": 20, "totalPages": 0, "page": 0})
        elif self.path == "/createFolder":
            traversal = ".." in form.get("path", [""])[0].split("/")
            if MODE == "disabled":
                self._result(1, "文件上传接口已禁用")
            elif traversal and MODE.startswith("patched"):
                self._result(1, "非法目录路径")
            elif traversal and form.get("folderName") == ["."]:
                self._result(1, "文件夹已存在")
            else:
                self._result(0, "SUCCESS")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
