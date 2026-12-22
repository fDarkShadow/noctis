#!/usr/bin/env python3
"""Raw TLS ClientHello mock (TCP 443) for the SSL/TLS version, SNI and ALPN/NPN detection feeds.

It parses the ClientHello and answers with a ServerHello shaped by the environment, or an alert. No handshake is
completed. HTTP:80 answers 200.

TLSP_VERSIONS  comma list of the accepted versions: 2.0, 3.0, 1.0, 1.1, 1.2, 1.3 (empty: every hello gets a
               protocol_version alert)
TLSP_SNI       1: echo an empty server_name extension when the hello carries SNI; alert: answer the
               unrecognized_name alert instead; 0: ignore SNI
TLSP_ALPN      server ALPN preference list (comma); the first one the client offered is selected
TLSP_NPN       protocols listed in the NPN extension (comma) when the client sent an empty one
TLSP_MODE      normal | other (HTTP 400 line on any input) | silent
"""
import os
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

VERSIONS = [v for v in os.environ.get("TLSP_VERSIONS", "1.2,1.3").split(",") if v]
SNI = os.environ.get("TLSP_SNI", "0")
ALPN = [p for p in os.environ.get("TLSP_ALPN", "").split(",") if p]
NPN = [p for p in os.environ.get("TLSP_NPN", "").split(",") if p]
MODE = os.environ.get("TLSP_MODE", "normal")
WIRE = {"3.0": 0x0300, "1.0": 0x0301, "1.1": 0x0302, "1.2": 0x0303}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")


def alert(desc):
    return b"\x15\x03\x03\x00\x02\x02" + bytes([desc])


def ext(t, d):
    return t.to_bytes(2, "big") + len(d).to_bytes(2, "big") + d


def parse_hello(data):
    """(client_version, {ext type: data}) of a ClientHello record, None when it is not one."""
    if len(data) < 44 or data[0] != 0x16 or data[5] != 0x01:
        return None
    cv = int.from_bytes(data[9:11], "big")
    off = 43
    off += 1 + data[off]
    off += 2 + int.from_bytes(data[off:off + 2], "big")
    off += 1 + data[off]
    exts = {}
    if off + 2 <= len(data):
        end = off + 2 + int.from_bytes(data[off:off + 2], "big")
        off += 2
        while off + 4 <= min(end, len(data)):
            t = int.from_bytes(data[off:off + 2], "big")
            n = int.from_bytes(data[off + 2:off + 4], "big")
            exts[t] = data[off + 4:off + 4 + n]
            off += 4 + n
    return cv, exts


def client_alpn(d):
    out, i = [], 2
    while i < len(d):
        n = d[i]
        out.append(d[i + 1:i + 1 + n].decode(errors="replace"))
        i += 1 + n
    return out


def server_hello(ver, exts):
    body = b"\x03\x03" if ver == 0x0304 else ver.to_bytes(2, "big")
    body += b"M" * 32 + b"\x00" + b"\xc0\x2f" + b"\x00"
    if exts:
        body += len(exts).to_bytes(2, "big") + exts
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    rec = 0x0303 if ver == 0x0304 else ver
    return b"\x16" + rec.to_bytes(2, "big") + len(hs).to_bytes(2, "big") + hs


def offers_tls13(d):
    return b"\x03\x04" in [d[i:i + 2] for i in range(1, len(d), 2)]


def reply(data):
    if data and data[0] & 0x80 and len(data) > 3 and data[2] == 0x01:  # SSLv2 CLIENT-HELLO
        if "2.0" in VERSIONS:
            body = b"\x04\x00\x00\x02" + b"\x00" * 6
            return bytes([0x80, len(body)]) + body
        return b""
    hello = parse_hello(data)
    if hello is None:
        return b"HTTP/1.1 400 Bad Request\r\n\r\n"
    cv, exts = hello
    sv = None
    if 0x002B in exts and offers_tls13(exts[0x002B]) and "1.3" in VERSIONS:
        sv = 0x0304
    else:
        ok = [w for k, w in WIRE.items() if k in VERSIONS and w <= cv]
        if ok:
            sv = max(ok, key=lambda w: 0 if w == 0x0300 else w)
    if sv is None:
        return alert(70)
    if 0x0000 in exts and SNI == "alert":
        return alert(112)
    out = b""
    if sv != 0x0304:
        if 0x0000 in exts and SNI == "1":
            out += ext(0x0000, b"")
        if 0x0010 in exts and ALPN:
            sel = next((p for p in ALPN if p in client_alpn(exts[0x0010])), None)
            if sel:
                inner = bytes([len(sel)]) + sel.encode()
                out += ext(0x0010, len(inner).to_bytes(2, "big") + inner)
        if 0x3374 in exts and NPN:
            out += ext(0x3374, b"".join(bytes([len(p)]) + p.encode() for p in NPN))
    else:
        out += ext(0x002B, b"\x03\x04")
    return server_hello(sv, out)


def handle(c):
    try:
        c.settimeout(5)
        if MODE == "silent":
            time.sleep(7)
            return
        data = c.recv(8192)
        if MODE == "other":
            c.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
        elif data:
            c.sendall(reply(data))
    except OSError:
        pass
    finally:
        c.close()


def raw_tls(port):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(16)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    threading.Thread(target=raw_tls, args=(int(os.environ.get("TLS_PORT", "443")),), daemon=True).start()
    HTTPServer(("0.0.0.0", int(os.environ.get("HTTP_PORT", "80"))), Handler).serve_forever()
