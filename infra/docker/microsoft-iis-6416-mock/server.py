#!/usr/bin/env python3
"""Microsoft IIS / HTTP.sys mock — multi-range read over HTTP/2 (IIS2Bleed,
CVE-2026-145705).

HTTPS:443 negotiates ALPN h2 (HTTP/2 via the h2 library); HTTP:80 and any client
that does not offer h2 get HTTP/1.1. The static files are /iisstart.htm and
/welcome.png; a path is "cached" once it was fetched.

IIS_MODE:
  vuln     a cached file asked with `Range: bytes=0-,0-` over HTTP/2 answers 206
           with the file followed by adjacent memory (a fake web.config).
  patched  the same request answers a well-formed multipart/byteranges 206 holding
           two copies of the file (2 x length + framing), nothing else.
  h1only   HTTP/1.1 only (no h2 ALPN): an h2-only client cannot connect.
  nginx    vulnerable behaviour but Server: nginx (not an IIS target).
  blanket  every Range request answers a huge 206, even for a missing path.
"""
import os
import socket
import ssl
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn

import h2.config
import h2.connection
import h2.events
from mocklib import CERT_FILE, KEY_FILE

MODE = os.environ.get("IIS_MODE", "patched")
SERVER = "nginx" if MODE == "nginx" else "Microsoft-HTTPAPI/2.0"

FILES = {
    "/iisstart.htm": (b"<html><head><title>IIS Windows Server</title></head>"
                      b"<body>NOCTIS_IIS_WELCOME " + b"x" * 400 + b"</body></html>", "text/html"),
    "/welcome.png": (b"\x89PNG\r\n\x1a\n" + b"NOCTIS_IIS_PNG" * 20, "image/png"),
}
LEAK = (b"<configuration><system.web><machineKey validationKey=\"0000\" "
        b"decryptionKey=\"0000\"/></system.web></configuration>" * 40)
CACHED = set()
BOUNDARY = "noctisboundary"


def respond(method, path, headers):
    """-> (status, [(name, value)], body) for one request."""
    h = {k.lower(): v for k, v in headers.items()}
    entry = FILES.get(path)
    base = [("server", SERVER)]
    if MODE == "blanket" and "range" in h:
        return 206, base, b"B" * 20000
    if entry is None:
        return 404, base, b"Not Found"
    data, ctype = entry
    rng = h.get("range", "")
    multi = rng.replace(" ", "") == "bytes=0-,0-"
    if not multi:
        CACHED.add(path)
        return 200, base + [("content-type", ctype)], data
    if MODE in ("vuln", "nginx") and path in CACHED:
        return 206, base + [("content-type", ctype)], data + LEAK
    parts = b"".join(
        (f"--{BOUNDARY}\r\nContent-Type: {ctype}\r\nContent-Range: bytes 0-{len(data) - 1}/{len(data)}\r\n\r\n").encode()
        + data + b"\r\n" for _ in range(2)) + f"--{BOUNDARY}--\r\n".encode()
    return 206, base + [("content-type", f"multipart/byteranges; boundary={BOUNDARY}")], parts


class H1Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        status, hdrs, body = respond("GET", self.path, dict(self.headers))
        self.send_response(status)
        for k, v in hdrs:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def serve_h2(sock):
    conn = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=False))
    conn.initiate_connection()
    sock.sendall(conn.data_to_send())
    reqs = {}
    try:
        while True:
            data = sock.recv(65535)
            if not data:
                return
            for ev in conn.receive_data(data):
                if isinstance(ev, h2.events.RequestReceived):
                    reqs[ev.stream_id] = {k.decode() if isinstance(k, bytes) else k:
                                          v.decode() if isinstance(v, bytes) else v
                                          for k, v in ev.headers}
                elif isinstance(ev, h2.events.StreamEnded) and ev.stream_id in reqs:
                    r = reqs.pop(ev.stream_id)
                    status, hdrs, body = respond(r.get(":method"), r.get(":path", "/"), r)
                    conn.send_headers(ev.stream_id, [(":status", str(status))] + hdrs
                                      + [("content-length", str(len(body)))])
                    sent = 0
                    while sent < len(body):
                        n = min(len(body) - sent, conn.local_flow_control_window(ev.stream_id),
                                conn.max_outbound_frame_size)
                        if n <= 0:
                            sock.sendall(conn.data_to_send())
                            more = sock.recv(65535)
                            if not more:
                                return
                            conn.receive_data(more)
                            continue
                        conn.send_data(ev.stream_id, body[sent:sent + n])
                        sent += n
                    conn.end_stream(ev.stream_id)
            sock.sendall(conn.data_to_send())
    except Exception:
        pass
    finally:
        sock.close()


class TLSServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True

    def get_request(self):
        sock, addr = self.socket.accept()
        return sock, addr

    def finish_request(self, request, client_address):
        try:
            tls = CTX.wrap_socket(request, server_side=True)
        except (ssl.SSLError, OSError):
            return
        if tls.selected_alpn_protocol() == "h2":
            serve_h2(tls)
        else:
            self.RequestHandlerClass(tls, client_address, self)


class H1Server(ThreadingMixIn, HTTPServer):
    daemon_threads = True


CTX = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
CTX.load_cert_chain(CERT_FILE, KEY_FILE)
CTX.set_alpn_protocols(["http/1.1"] if MODE == "h1only" else ["h2", "http/1.1"])

if __name__ == "__main__":
    https = TLSServer(("0.0.0.0", 443), H1Handler)
    threading.Thread(target=https.serve_forever, daemon=True).start()
    H1Server(("0.0.0.0", 80), H1Handler).serve_forever()
