#!/usr/bin/env python3
"""eNet JSON-RPC login: vuln (admin/admin), user (user/user only), patched, acceptall (any password)."""
import os
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("ENET_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != "/jsonrpc/management":
            return self._send(404, "Not found")
        try:
            req = json.loads(raw)
            method, params, rid = req["method"], req.get("params") or {}, req.get("id")
        except (ValueError, KeyError, TypeError):
            return self._send(400, "Bad request")
        if method == "userLogout":
            return self._reply({"result": None}, rid)
        pair = (params.get("userName"), params.get("userPassword"))
        good = {"vuln": [("admin", "admin"), ("user", "user")], "user": [("user", "user")]}.get(MODE, [])
        if method == "userLogin" and (pair in good or MODE == "acceptall"):
            return self._reply({"result": {}}, rid, [("Set-Cookie", "INSTASESSIONID=mock; Path=/")])
        self._reply({"error": {"code": -29998, "message": "Invalid user name or password"}}, rid)

    def _reply(self, payload, rid, headers=()):
        payload.update(jsonrpc="2.0", id=rid)
        self._send(200, json.dumps(payload), "application/json", headers)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
