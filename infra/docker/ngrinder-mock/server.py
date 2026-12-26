#!/usr/bin/env python3
# NAVER nGrinder (CVE-2024-28213): /login page and the agent controller on 16001.
# Modes: vuln (3.5.8, runs the pause), patched (3.5.9, resets), closed (3.5.8, port filtered),
# silent (3.5.8, port that never answers), hotfix (3.5.8 page, port resets), old (3.4 release, would delay
# if probed, but must not be), other (another product, same delays on 16001).
import os
import socket
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("NGRINDER_MODE", "patched")
VERSION = {"patched": "3.5.9", "old": "3.4.4"}.get(MODE, "3.5.8")


def agent(conn):
    with conn:
        conn.settimeout(10)
        data = b""
        try:
            while len(data) < 1289:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                data += chunk
            if MODE == "silent":
                time.sleep(20)
            elif MODE in ("patched", "hotfix"):
                conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            else:
                time.sleep(min(struct.unpack(">q", data[1108:1116])[0], 10000) / 1000)
        except OSError:
            pass


def listen():
    srv = socket.create_server(("0.0.0.0", int(os.environ.get("NGRINDER_AGENT_PORT", "16001"))))
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=agent, args=(conn,), daemon=True).start()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path != "/login":
            self._send(404, "Not found")
        elif MODE == "other":
            self._send(200, "<html><title>Login</title>version: '3.5.8'</html>")
        else:
            self._send(200, "<script>\n  window.ngrinder = {\n    contextPath: '',\n    version: '%s',\n  };\n</script>" % VERSION)


if MODE != "closed":
    threading.Thread(target=listen, daemon=True).start()

if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
