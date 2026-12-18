#!/usr/bin/env python3
"""PC Worx (Phoenix Contact PLC) TCP 1962 mock.

PCWORX_MODE:
  vuln     / answers the three-message PC Worx session (session id in byte 17 of the first reply, PLC type and
             firmware version in the last reply)
  patched  / accepts the connection and closes it without a reply
  other    / answers with an unrelated text greeting
  partial  / answers the first message with 0x81 but then drops the session (no identification)
"""
import os
import socket
import threading

MODE = os.environ.get("PCWORX_MODE", "patched")
PORT = int(os.environ.get("PCWORX_PORT", "1962"))
SID = 0x2A


def reply1():
    b = bytearray(24)
    b[0] = 0x81
    b[1] = 0x01
    b[3] = 0x18
    b[17] = SID
    return bytes(b)


def reply2():
    b = bytearray(16)
    b[0] = 0x81
    b[1] = 0x05
    b[3] = 0x10
    b[11] = SID
    return bytes(b)


def reply3():
    b = bytearray(160)
    b[0] = 0x81
    b[1] = 0x06
    b[3] = 0xA0
    b[11] = SID
    b[30:66] = b"ILC 151 ETH".ljust(36, b"\x00")
    b[66:72] = b"3.95  "
    b[79:91] = b"Jan 12 2015 "
    b[91:100] = b"10:20:30 "
    return bytes(b)


def handle(c):
    try:
        c.settimeout(5)
        d = c.recv(512)
        if MODE == "other":
            c.sendall(b"220 hello\r\n")
        elif MODE in ("vuln", "partial") and d[:2] == b"\x01\x01" and b"IBETH01N0_M" in d:
            c.sendall(reply1())
            d = c.recv(512)
            if MODE == "vuln" and d[:2] == b"\x01\x05" and len(d) == 22 and d[11] == SID:
                c.sendall(reply2())
                d = c.recv(512)
                if d[:2] == b"\x01\x06" and len(d) == 14 and d[11] == SID:
                    c.sendall(reply3())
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
