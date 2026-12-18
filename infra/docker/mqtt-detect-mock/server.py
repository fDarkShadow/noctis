#!/usr/bin/env python3
"""MQTT broker detection mock (no CVE).

MQTT_DETECT_MODE
  anon     CONNACK return code 0; a SUBSCRIBE to $SYS/broker/version is answered with SUBACK + the version PUBLISH
  auth     CONNACK return code 5 (not authorised)
  patched  not an MQTT broker: the connection is closed without a reply
  echo     reflects whatever it receives (a CONNECT is not a CONNACK)
  badlen   answers 0x20 with a wrong remaining length (not a CONNACK)
"""
import os
import socket
import threading

MODE = os.environ.get("MQTT_DETECT_MODE", "patched")
PORT = int(os.environ.get("MQTT_DETECT_PORT", "1883"))
TOPIC = b"$SYS/broker/version"
PAYLOAD = b"mosquitto version 2.0.15"


def publish():
    body = len(TOPIC).to_bytes(2, "big") + TOPIC + PAYLOAD
    return bytes([0x30, len(body)]) + body


def handle(conn):
    try:
        conn.settimeout(5)
        data = conn.recv(4096)
        if not data:
            return
        if MODE == "echo":
            conn.sendall(data)
        elif data[0] == 0x10 and MODE in ("anon", "auth", "badlen"):
            if MODE == "badlen":
                conn.sendall(bytes([0x20, 0x07, 0, 0, 0, 0, 0, 0, 0]))
                return
            conn.sendall(bytes([0x20, 0x02, 0x00, 0x00 if MODE == "anon" else 0x05]))
            if MODE == "anon":
                sub = conn.recv(4096)
                if sub and sub[0] == 0x82 and TOPIC in sub:
                    conn.sendall(bytes([0x90, 0x03, sub[2], sub[3], 0x00]) + publish())
    except OSError:
        pass
    finally:
        conn.close()


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
