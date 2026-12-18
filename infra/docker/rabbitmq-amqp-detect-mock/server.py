#!/usr/bin/env python3
"""RabbitMQ AMQP 0-9-1 (TCP 5672) detection mock (no CVE).

Answers the 8-byte protocol header "AMQP" 00 00 09 01 with a Connection.Start frame.

AMQPD_MODE:
  vuln     server properties carry product = RabbitMQ and version = 3.12.4
  other    another broker (product = Other Broker): must not be reported
  echo     sends the request back unchanged (honeypot)
  patched  accepts the connection and closes it without a reply
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("AMQPD_MODE", "patched")
PORT = int(os.environ.get("AMQPD_PORT", "5672"))


def longstr_field(name, value):
    n = name.encode()
    v = value.encode()
    return bytes([len(n)]) + n + b"S" + struct.pack(">I", len(v)) + v


def start_frame(product, version):
    table = longstr_field("product", product) + longstr_field("version", version) + longstr_field("platform", "Erlang/OTP")
    payload = struct.pack(">HHBB", 10, 10, 0, 9) + struct.pack(">I", len(table)) + table
    payload += struct.pack(">I", 5) + b"PLAIN" + struct.pack(">I", 5) + b"en_US"
    return struct.pack(">BHI", 1, 0, len(payload)) + payload + b"\xce"


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(2048)
        if not data.startswith(b"AMQP"):
            return
        if MODE == "vuln":
            c.sendall(start_frame("RabbitMQ", "3.12.4"))
        elif MODE == "other":
            c.sendall(start_frame("Other Broker", "1.0.0"))
        elif MODE == "echo":
            c.sendall(data)
    except OSError:
        pass
    finally:
        c.close()


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", PORT))
    s.listen(16)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
