#!/usr/bin/env python3
"""Apache ActiveMQ mock — web console (Jolokia) on 80/443 + OpenWire on 61616.

OpenWire: every client is greeted with a loose-encoded WireFormatInfo frame whose
marshalled properties carry ProviderVersion = ACTIVEMQ_VERSION (a real broker sends
it before reading anything). An ExceptionResponse frame (type 0x1f) is parsed like
BaseDataStreamMarshaller.looseUnmarsalThrowable: on the vuln variant a
ClassPathXmlApplicationContext throwable makes the mock GET the message URL, as the
vulnerable broker's Spring context does; the patched variant rejects the class
(OpenWireUtil.validateIsThrowable) and never fetches it.
"""
import os
import socket
import struct
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

ACTIVEMQ_VERSION = os.environ.get("ACTIVEMQ_VERSION", "5.17.6")
VULN_MODE = os.environ.get("ACTIVEMQ_MODE", "patched") == "vuln"
OPENWIRE_PORT = int(os.environ.get("OPENWIRE_PORT", "61616"))
SPRING_CTX = "org.springframework.context.support.ClassPathXmlApplicationContext"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.startswith("/api/jolokia"):
            # Jolokia wildcard read: the attribute is nested under the MBean name.
            body = (
                '{"request":{"mbean":"org.apache.activemq:brokerName=*,type=Broker",'
                '"attribute":"BrokerVersion","type":"read"},"value":{'
                '"org.apache.activemq:brokerName=mock-broker,type=Broker":{"BrokerVersion":"'
                + ACTIVEMQ_VERSION + '"}},"timestamp":1700000000,"status":200}'
            )
            self._send(200, body)
        elif self.path == "/" or self.path.startswith("/?"):
            self._send(200, "<html><title>Apache ActiveMQ</title></html>", "text/html")
        else:
            self._send(404, '{"error":"not found"}')

    def do_POST(self):
        self.do_GET()


# ── OpenWire ────────────────────────────────────────────────────────────────

def _utf(s):
    b = s.encode()
    return struct.pack(">H", len(b)) + b


def wire_format_info():
    props = [
        ("TcpNoDelayEnabled", b"\x01\x01"),
        ("SizePrefixDisabled", b"\x01\x00"),
        ("CacheSize", b"\x05" + struct.pack(">i", 1024)),
        ("ProviderName", b"\x09" + _utf("ActiveMQ")),
        ("StackTraceEnabled", b"\x01\x01"),
        ("PlatformDetails", b"\x09" + _utf("JVM: 11.0.21, 11.0.21+9, Eclipse Adoptium, OS: Linux")),
        ("CacheEnabled", b"\x01\x01"),
        ("TightEncodingEnabled", b"\x01\x01"),
        ("MaxFrameSize", b"\x06" + struct.pack(">q", 104857600)),
        ("MaxInactivityDuration", b"\x06" + struct.pack(">q", 30000)),
        ("MaxInactivityDurationInitalDelay", b"\x06" + struct.pack(">q", 10000)),
        ("ProviderVersion", b"\x09" + _utf(ACTIVEMQ_VERSION)),
    ]
    pm = struct.pack(">i", len(props)) + b"".join(_utf(k) + v for k, v in props)
    body = b"\x01" + b"ActiveMQ" + struct.pack(">i", 12) + b"\x01" + struct.pack(">i", len(pm)) + pm
    return struct.pack(">i", len(body)) + body


def _read_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise EOFError
        buf += chunk
    return buf


def _loose_string(data, off):
    if data[off] == 0:
        return None, off + 1
    (n,) = struct.unpack(">H", data[off + 1:off + 3])
    return data[off + 3:off + 3 + n].decode("utf-8", "replace"), off + 3 + n


def handle_exception_response(data):
    # data = command bytes after the type byte: commandId(4) responseRequired(1)
    # correlationId(4) throwable-notnull(1) className message
    off = 9
    if data[off] == 0:
        return
    cls, off = _loose_string(data, off + 1)
    msg, off = _loose_string(data, off)
    if not VULN_MODE:
        return  # validateIsThrowable(): not a Throwable subclass → rejected
    if cls == SPRING_CTX and msg and msg.startswith("http"):
        try:
            urllib.request.urlopen(msg, timeout=5).read()
        except Exception:
            pass  # the bean definition never loads: the context fails, like a real broker


def openwire_client(conn):
    try:
        conn.sendall(wire_format_info())
        while True:
            (size,) = struct.unpack(">i", _read_exact(conn, 4))
            if size <= 0 or size > 1 << 20:
                return  # maxFrameSize exceeded → the broker drops the connection
            frame = _read_exact(conn, size)
            if frame[0] == 0x1F:
                handle_exception_response(frame[1:])
                return  # unmarshal fails after the throwable → connection closed
    except Exception:
        pass
    finally:
        conn.close()


def openwire_server():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", OPENWIRE_PORT))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=openwire_client, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    threading.Thread(target=openwire_server, daemon=True).start()
    serve(Handler, HTTPServer)
