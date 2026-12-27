#!/usr/bin/env python3
"""OPC UA over HTTPS stand-in (CVE-2024-42513): GetEndpoints on POST /discovery, and the TLS handshake of a
.NET Standard server before (no client certificate request) or after 1.5.374.158.

LOT_MODE: "" (the stack), "nomtls" (fixed release with HttpsMutualTls off: policy None, no certificate
request), "other" (another OPC UA stack offering the same endpoint).
"""
import os
import ssl
import struct
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import CERT_FILE, KEY_FILE

VULN = os.environ.get("LOT_VARIANT", "patched") == "vuln"
MODE = os.environ.get("LOT_MODE", "")
PREFIX = "http://opcfoundation.org/UA/SecurityPolicy#"
PROFILE = "http://opcfoundation.org/UA-Profile/Transport/"


def text(value):
    data = value.encode()
    return struct.pack("<i", len(data)) + data


def endpoint(mode, policy, profile):
    token = (text("1") + struct.pack("<i", 1) + struct.pack("<ii", -1, -1) + text(PREFIX + "Basic256Sha256"))
    return struct.pack("<i", mode) + text(PREFIX + policy) + struct.pack("<i", 1) + token + text(PROFILE + profile)


def endpoints():
    https = endpoint(1, "None", "https-uabinary") if MODE == "nomtls" else endpoint(3, "Basic256Sha256",
                                                                                  "https-uabinary")
    return bytes.fromhex("0100af01") + bytes(24) + https + endpoint(3, "Basic256Sha256", "uatcp-uasc-uabinary")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "nginx" if MODE == "other" else "Kestrel"
    sys_version = ""

    def log_message(self, *args):
        pass

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        data = endpoints()
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)
        self.close_connection = True


if __name__ == "__main__":
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT_FILE, KEY_FILE)
    if not VULN and MODE != "nomtls":
        ctx.verify_mode = ssl.CERT_OPTIONAL
        ctx.load_verify_locations(CERT_FILE)
    server = HTTPServer(("0.0.0.0", 443), Handler)
    server.socket = ctx.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    server.serve_forever()
