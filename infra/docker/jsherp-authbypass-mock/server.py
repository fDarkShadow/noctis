#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("JSHERP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", server=None):
        body = body.encode()
        self.send_response_only(code)
        self.send_header("Server", server or "mock")
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        # raw request path, as the session filter of jshERP sees it (getRequestURI)
        raw = self.path.split("?")[0]
        data = '{"code":500,"data":{"message":"service error"}}'
        if MODE == "catchall":
            return self._send(200, data)
        if MODE == "vuln":  # 3.5: "/user/login" anywhere in the path, no ".." check
            allowed = "/user/login" in raw or raw.startswith("/jshERP-boot/webjars")
        elif MODE == "vuln_2025_08":  # fbda24da: "../" and "..;/" rejected
            allowed = "../" not in raw and "..;/" not in raw and raw.startswith("/jshERP-boot/webjars")
        else:
            allowed = ".." not in raw and raw.startswith("/jshERP-boot/webjars")
        if not allowed:
            return self._send(500, "loginOut")
        # container normalisation: drop path parameters, then resolve dot segments
        parts = []
        for seg in raw.split("/"):
            seg = seg.split(";")[0]
            if seg == "..":
                parts = parts[:-1]
            elif seg:
                parts.append(seg)
        if "/" + "/".join(parts) == "/jshERP-boot/unit/info":
            return self._send(200, data)
        return self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
