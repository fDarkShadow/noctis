#!/usr/bin/env python3
"""Milvus Proxy gRPC mock (CVE-2025-64513), cleartext HTTP/2 on 80 and TLS (ALPN h2) on 443.

MILVUS_MODE: vuln (the sourceID header skips authentication) / patched (header ignored) / noauth (authorization
disabled, every call answered) / vuln_rc (vulnerable,
10-character version, whose protobuf length byte is a newline) / other (another gRPC server that does not know the method)."""
import base64
import os
import socketserver
import ssl
import threading

import h2.config
import h2.connection
import h2.events

from mocklib import CERT_FILE, KEY_FILE

MODE = os.environ.get("MILVUS_MODE", "patched")
MEMBER = base64.b64encode(b"@@milvus-member@@").decode()
# GetVersionResponse{status{}, version "2.5.20"} in one gRPC frame.
REPLY = b"\x00\x00\x00\x00\x0a" + b"\x0a\x00\x12\x06" + b"2.5.20"
REPLY_RC = b"\x00\x00\x00\x00\x0e" + b"\x0a\x00\x12\x0a" + b"2.5.20-rc1"


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        conn = h2.connection.H2Connection(h2.config.H2Configuration(client_side=False, header_encoding="utf-8"))
        conn.initiate_connection()
        try:
            self.request.settimeout(20)
            self.request.sendall(conn.data_to_send())
            while True:
                data = self.request.recv(65536)
                if not data:
                    return
                for event in conn.receive_data(data):
                    if isinstance(event, h2.events.RequestReceived):
                        self.answer(conn, event)
                self.request.sendall(conn.data_to_send())
        except Exception:
            return

    def answer(self, conn, event):
        headers = dict(event.headers)
        stream = event.stream_id
        head = [(":status", "200"), ("content-type", "application/grpc")]
        if MODE == "other" or headers.get(":path") != "/milvus.proto.milvus.MilvusService/GetVersion":
            conn.send_headers(stream, head + [("grpc-status", "12")], end_stream=True)
        elif MODE == "noauth" or (MODE in ("vuln", "vuln_rc") and headers.get("sourceid") == MEMBER):
            conn.send_headers(stream, head)
            conn.send_data(stream, REPLY_RC if MODE == "vuln_rc" else REPLY)
            conn.send_headers(stream, [("grpc-status", "0")], end_stream=True)
        else:
            conn.send_headers(stream, head + [("grpc-status", "16"), ("grpc-message", "missing authorization in header")], end_stream=True)


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


def run(http_port=80, https_port=443):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT_FILE, KEY_FILE)
    ctx.set_alpn_protocols(["h2"])
    tls = Server(("0.0.0.0", https_port), Handler)
    tls.socket = ctx.wrap_socket(tls.socket, server_side=True)
    threading.Thread(target=tls.serve_forever, daemon=True).start()
    Server(("0.0.0.0", http_port), Handler).serve_forever()


if __name__ == "__main__":
    run()
