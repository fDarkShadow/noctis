#!/usr/bin/env python3
"""Web Presenter control protocol on TCP 9977 (CVE-2025-57437), blocks as in Blackmagic's protocol document.

PRESENTER_MODE vuln = full state dump, patched = preamble only. PRESENTER_MODEL overrides the model name.
PRESENTER_NO_RELEASE=1 leaves out the "Software Release" line.
"""
import os
import socket
import threading

VULN = os.environ.get("PRESENTER_MODE", "patched") == "vuln"
MODEL = os.environ.get("PRESENTER_MODEL", "Blackmagic Web Presenter HD")
PREAMBLE = "PROTOCOL PREAMBLE:\nVersion: 1.2\n\n"
STATE = ("IDENTITY:\nModel: %s\nLabel: %s\nUnique ID: 00112233445566778899AABBCCDDEEFF\n\n"
         "VERSION:\nProduct ID: BE73\nHardware Version: 0100\nSoftware Release: 3.3\n\n"
         "STREAM SETTINGS:\nVideo Mode: Auto\nCurrent Platform: YouTube\nStream Key: noct-isex-ampl-ekey\n"
         "Current URL: rtmp://a.rtmp.youtube.com/live2\n\nEND PRELUDE:\n\n") % (MODEL, MODEL)


if os.environ.get("PRESENTER_NO_RELEASE") == "1":
    STATE = STATE.replace("Software Release: 3.3\n", "")


def handle(conn):
    try:
        conn.sendall((PREAMBLE + (STATE if VULN else "END PRELUDE:\n\n")).encode())
        conn.settimeout(10)
        conn.recv(256)
    except OSError:
        pass
    finally:
        conn.close()


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", 9977))
    s.listen(16)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
