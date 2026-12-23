#!/usr/bin/env python3
"""Hue Bridge Pro mock: /api/config over HTTP/HTTPS and an MQTT CONNECT responder.

HUE_MODE  vuln (affected software, anonymous MQTT) | patched (fixed software, MQTT refused)
HUE_MODEL model reported by /api/config (default BSB003)
HUE_MQTT  overrides the broker: accept | refuse | drop (accepts then closes) | off
"""
import json
import os
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("HUE_MODE", "patched") == "vuln"
MODEL = os.environ.get("HUE_MODEL", "BSB003")
MQTT = os.environ.get("HUE_MQTT", "accept" if VULN else "refuse")
CONFIG = json.dumps({"name": "Hue Bridge", "datastoreversion": "180",
                     "swversion": "2071193000" if VULN else "2071318010", "apiversion": "1.77.0",
                     "mac": "c4:29:96:00:00:00", "bridgeid": "C42996FFFE000000",
                     "factorynew": False, "modelid": MODEL}, separators=(",", ":")).encode()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        ok = self.path == "/api/config"
        body = CONFIG if ok else b"Not found"
        self.send_response(200 if ok else 404)
        self.send_header("Content-Type", "application/json" if ok else "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def mqtt_client(conn):
    try:
        conn.settimeout(5)
        conn.recv(1024)
        if MQTT == "drop":
            return
        conn.sendall(bytes([0x20, 0x02, 0x00, 0x00 if MQTT == "accept" else 0x05]))
    except OSError:
        pass
    finally:
        conn.close()


def mqtt():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", int(os.environ.get("HUE_MQTT_PORT", "1883"))))
    s.listen(16)
    while True:
        conn, _ = s.accept()
        threading.Thread(target=mqtt_client, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    if MQTT != "off":
        threading.Thread(target=mqtt, daemon=True).start()
    serve(Handler, HTTPServer)
