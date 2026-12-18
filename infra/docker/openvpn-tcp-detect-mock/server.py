#!/usr/bin/env python3
<<<<<<< HEAD
"""OpenVPN (TCP, port 1194) detection mock (no CVE).

OVPN_MODE:
  vuln     answers the framed hard-reset client packet with a hard-reset server reply acknowledging packet 0
  ack      same with the P_ACK_V1 opcode (0x28)
  badsid   right opcode and ack but another remote session id (must not be reported)
  badack   hard-reset reply that acknowledges nothing (must not be reported)
  badlen   hard-reset reply whose length prefix does not match the frame (must not be reported)
  echo     sends the request back unchanged (honeypot)
  patched  accepts the connection and closes it without a reply
  other    answers with an unrelated text greeting
"""
import os
import socket
import threading

MODE = os.environ.get("OVPN_MODE", "patched")
PORT = int(os.environ.get("OVPN_PORT", "1194"))


def reply(op=0x40, ack=b"\x01\x00\x00\x00\x00", lie=0, sid=b"\x11\x22\x33\x44\x55\x66\x77\x88"):
    body = bytes([op]) + b"\xaa\xbb\xcc\xdd\x01\x02\x03\x04" + ack + sid + b"\x00\x00\x00\x00"
    return (len(body) + lie).to_bytes(2, "big") + body
=======
"""OpenVPN (TCP 1194) mock.

OPENVPN_MODE:
  vuln     / answers a client hard reset with a server hard reset (acks packet 0, echoes the session id)
  patched  / reads the request and closes without a reply
  echo     / echoes the request back (a reflector must not be reported)
  wrongsid / valid-looking server reset whose remote session id is not the one sent
  other    / answers with an unrelated text reply
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("OPENVPN_MODE", "patched")
PORT = int(os.environ.get("OPENVPN_PORT", "1194"))


def reset_reply(sid):
    body = bytes([8 << 3]) + os.urandom(8) + b"\x01" + bytes(4) + sid + bytes(4)
    return struct.pack(">H", len(body)) + body
>>>>>>> origin/main


def handle(c):
    try:
        c.settimeout(5)
<<<<<<< HEAD
        data = c.recv(2048)
        if len(data) < 3 or data[2] != 0x38:
            return
        if MODE == "vuln":
            c.sendall(reply())
        elif MODE == "ack":
            c.sendall(reply(op=0x28))
        elif MODE == "badsid":
            c.sendall(reply(sid=b"\x99" * 8))
        elif MODE == "badack":
            c.sendall(reply(ack=b"\x00\x00\x00\x00\x00"))
        elif MODE == "badlen":
            c.sendall(reply(lie=5))
        elif MODE == "echo":
            c.sendall(data)
        elif MODE == "other":
            c.sendall(b"220 hello openvpn\r\n")
=======
        data = c.recv(512)
        if len(data) < 16 or data[2] >> 3 != 7:
            return
        sid = data[3:11]
        if MODE == "vuln":
            c.sendall(reset_reply(sid))
        elif MODE == "wrongsid":
            c.sendall(reset_reply(os.urandom(8)))
        elif MODE == "echo":
            c.sendall(data)
        elif MODE == "other":
            c.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
>>>>>>> origin/main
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
