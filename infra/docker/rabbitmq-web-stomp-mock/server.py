#!/usr/bin/env python3
"""RabbitMQ Web STOMP mock (CVE-2026-67230): WebSocket on /ws.

RMQ_MODE=vuln: no login timeout, a ping is always answered.
RMQ_MODE=patched: closes with "STOMP died" after 10 s without login.
RMQ_MODE=other: another WebSocket server (no STOMP sub-protocol).
RMQ_MODE=http: plain web server without WebSocket.
"""
import os
import select
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("RMQ_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        if MODE == "http" or self.path != "/ws" or self.headers.get("Upgrade", "").lower() != "websocket":
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.wfile.write(b"HTTP/1.1 101 Switching Protocols\r\nconnection: Upgrade\r\nupgrade: websocket\r\n"
                         b"server: Cowboy\r\n" +
                         (b"sec-websocket-protocol: v12.stomp\r\n" if MODE != "other" else b"") + b"\r\n")
        self.wfile.flush()
        self.close_connection = True
        if MODE == "patched" and not select.select([self.connection], [], [], 10)[0]:
            self.wfile.write(b"\x88\x0c\x03\xe8STOMP died")
            return
        while True:
            if not select.select([self.connection], [], [], 40)[0]:
                return
            frame = self.connection.recv(1024)
            if not frame:
                return
            if frame[0] == 0x89:
                self.wfile.write(b"\x8a\x00")
                self.wfile.flush()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
