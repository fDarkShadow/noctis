#!/usr/bin/env python3
"""Pimax PiPlayRpc WebSocket mock for CVE-2024-41889, modelled on PiTool's RpcServer.cpp.

PIMAX_MODE=vuln answers commands from any origin; patched refuses a foreign Origin.
PIMAX_VARIANT=echo is another WebSocket service that sends every message back.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("PIMAX_MODE", "patched") == "vuln"
ECHO = os.environ.get("PIMAX_VARIANT", "") == "echo"


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        foreign = "noctis.invalid" in self.headers.get("Origin", "")
        if self.headers.get("Upgrade", "").lower() != "websocket" or (not VULN and not ECHO and foreign):
            self.send_response(403)
            self.send_header("Content-Length", "0")
            self.end_headers()
            self.close_connection = True
            return
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.end_headers()
        self.wfile.flush()
        self.close_connection = True
        head = self.rfile.read(2)
        if len(head) < 2:
            return
        mask = self.rfile.read(4)
        data = self.rfile.read(head[1] & 0x7F)
        message = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
        if not ECHO:
            name = json.loads(message)["process"]
            message = ('{"error":"process %s is not exist"}' % name).encode()
        self.wfile.write(bytes([0x81, len(message)]) + message)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
