#!/usr/bin/env python3
"""CHARX SEC MQTT broker mock. CHARX_MODE: vuln | patched (refuses anonymous) |
other (anonymous broker without charger topics) | echo (returns what it receives) |
slow (vuln, publishes only after 3 s)."""
import os
import socket
import threading
import time

MODE = os.environ.get("CHARX_MODE", "patched")
TOPIC = b"charging_controllers/a1b2c3d4/data/iec_61851_state"


def publish(topic, payload):
    body = len(topic).to_bytes(2, "big") + topic + payload
    return bytes([0x31, len(body)]) + body


def handle(c):
    try:
        c.settimeout(40)
        first = c.recv(1024)
        if MODE == "echo":
            c.sendall(b"\x20\x02\x00\x00")
            c.sendall(c.recv(1024) or first)
            return
        if MODE == "patched":
            c.sendall(b"\x20\x02\x00\x05")
            return
        c.sendall(b"\x20\x02\x00\x00")
        if not c.recv(1024):
            return
        suback = b"\x90\x04\x00\x01\x00\x00"
        if MODE == "vuln":
            c.sendall(suback + publish(TOPIC, b'"A1"'))
        elif MODE == "slow":
            c.sendall(suback)
            time.sleep(3)
            c.sendall(publish(TOPIC, b'"A1"'))
        else:
            c.sendall(suback)
        c.recv(1024)
    except OSError:
        pass
    finally:
        c.close()


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", int(os.environ.get("MQTT_PORT", "1883"))))
    s.listen(16)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
