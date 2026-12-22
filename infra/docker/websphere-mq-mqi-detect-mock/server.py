#!/usr/bin/env python3
"""Minimal IBM MQ (MQI) listener mock on TCP 1414.

MQI_MODE:
  vuln     - answers an INITIAL_DATA segment with a 200-byte "TSH " segment: queue manager QM_NOCTIS, product MQMM09010000
  patched  - no MQ behind the port: reads the segment, sends nothing
  echo     - echoes everything it receives (must not be reported)
  retry    - rejects the first capability set (reply code 2, 100 bytes), answers the next one like "vuln"
  other    - answers with a text line (must not be reported)
"""
import os, socket, threading
MODE = os.environ.get("MQI_MODE", "patched")
PORT = int(os.environ.get("MQI_PORT", "1414"))
CAP = 33  # offset of the capability byte in the INITIAL_DATA segment


def reply():
    b = bytearray(b" " * 200)
    b[0:4] = b"TSH "
    b[4:8] = (200).to_bytes(4, "big")
    b[76:76 + 48] = b"QM_NOCTIS".ljust(48)
    b[176:188] = b"MQMM09010000"
    return bytes(b)


def handle(c):
    try:
        c.settimeout(5)
        req = c.recv(4096)
        if MODE == "vuln" and req[:4] == b"TSH ":
            c.sendall(reply())
        elif MODE == "retry" and req[:4] == b"TSH ":
            while req[:4] == b"TSH ":
                if req[CAP] == 0x26:
                    c.sendall(b"TSH " + b" " * 92 + b"\x02\x00\x00\x00")
                else:
                    c.sendall(reply())
                    break
                req = c.recv(4096)
        elif MODE == "echo" and req:
            c.sendall(req)
        elif MODE == "other" and req:
            c.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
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
