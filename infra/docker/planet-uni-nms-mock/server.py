#!/usr/bin/env python3
"""Planet UNI-NMS mock: MongoDB (27017, MONGODB-CR), MQTT (1883), HTTPS web UI (8888).

UNINMS_MODE:
  vuln     built-in Mongo account (planet) and MQTT account (client) accepted, others refused
  patched  both built-in accounts refused
  open     no authentication: every password is accepted (not the hard-coded account finding)
  generic  MQTT accepts client like vuln, but no Planet database account and an unrelated web page
  webonly  like generic, with a web page naming the product (MQTT finding only)
"""
import hashlib
import os
import socket
import struct
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import make_https_server

MODE = os.environ.get("UNINMS_MODE", "patched")
NONCE = "2375531c32080ae8"


def recv_exact(c, n):
    data = b""
    while len(data) < n:
        chunk = c.recv(n - len(data))
        if not chunk:
            raise OSError("closed")
        data += chunk
    return data


def bson(doc):
    out = b""
    for name, value in doc.items():
        key = name.encode() + b"\x00"
        if isinstance(value, float):
            out += b"\x01" + key + struct.pack("<d", value)
        else:
            out += b"\x02" + key + struct.pack("<i", len(value) + 1) + value.encode() + b"\x00"
    return struct.pack("<i", len(out) + 5) + out + b"\x00"


def parse_bson(data):
    doc, i = {}, 4
    while i < len(data) - 1:
        kind = data[i]
        end = data.index(b"\x00", i + 1)
        name = data[i + 1:end].decode()
        i = end + 1
        if kind == 0x02:
            size = struct.unpack("<i", data[i:i + 4])[0]
            doc[name] = data[i + 4:i + 3 + size].decode()
            i += 4 + size
        elif kind == 0x10:
            doc[name] = struct.unpack("<i", data[i:i + 4])[0]
            i += 4
        else:
            break
    return doc


def authenticate(cmd):
    if MODE == "open":
        return True
    if MODE != "vuln" or cmd.get("user") != "planet" or cmd.get("nonce") != NONCE:
        return False
    digest = hashlib.md5(b"planet:mongo:123456").hexdigest()
    return cmd.get("key") == hashlib.md5((NONCE + "planet" + digest).encode()).hexdigest()


def mongo(c):
    try:
        c.settimeout(20)
        while True:
            length, rid, _, opcode = struct.unpack("<iiii", recv_exact(c, 16))
            body = recv_exact(c, length - 16)
            end = body.index(b"\x00", 4)
            if opcode != 2004 or body[4:end] != b"controller.$cmd":
                return
            cmd = parse_bson(body[end + 9:])
            if "getnonce" in cmd:
                reply = {"nonce": NONCE, "ok": 1.0}
            elif "authenticate" in cmd and authenticate(cmd):
                reply = {"dbname": "controller", "user": "planet", "ok": 1.0}
            else:
                reply = {"errmsg": "auth failed", "ok": 0.0}
            doc = bson(reply)
            head = struct.pack("<iiii", 36 + len(doc), 1, rid, 1)
            c.sendall(head + struct.pack("<iqii", 8, 0, 0, 1) + doc)
    except (OSError, ValueError, struct.error):
        pass
    finally:
        c.close()


def mqtt(c):
    try:
        c.settimeout(5)
        packet = c.recv(1024)
        fields, i = [], 12  # fixed header (2) + protocol name, level, flags, keepalive (10)
        while i + 2 <= len(packet):
            size = struct.unpack(">H", packet[i:i + 2])[0]
            fields.append(packet[i + 2:i + 2 + size])
            i += 2 + size
        accepted = MODE == "open" or (MODE in ("vuln", "generic", "webonly") and fields[1:] == [b"client", b"client"])
        c.sendall(b"\x20\x02\x00\x00" if accepted else b"\x20\x02\x00\x05")
    except OSError:
        pass
    finally:
        c.close()


def listen(port, handler):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(16)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handler, args=(c,), daemon=True).start()


class Web(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        title = "PLANET UNI-NMS-LITE" if MODE in ("vuln", "patched", "open", "webonly") else "Device console"
        body = f"<html><head><title>{title}</title></head><body>Login</body></html>".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    threading.Thread(target=listen, args=(int(os.environ.get("MONGO_PORT", "27017")), mongo), daemon=True).start()
    threading.Thread(target=listen, args=(int(os.environ.get("MQTT_PORT", "1883")), mqtt), daemon=True).start()
    make_https_server(Web, int(os.environ.get("WEB_PORT", "8888"))).serve_forever()
