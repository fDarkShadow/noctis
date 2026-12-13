#!/usr/bin/env python3
"""smallftpd FTP mock — RETR directory traversal.

SMALLFTPD_MODE
  vuln     anonymous login accepted; RETR ../../boot.ini answers "150 Data connection ready."
  patched  anonymous login accepted; RETR with a traversal answers "550 Access denied"
  blanket  every RETR answers 150 (the control must keep it clean)
  other    another product's greeting, vulnerable behaviour
"""
import os
import socket
import threading

MODE = os.environ.get("SMALLFTPD_MODE", "patched")
PORT = int(os.environ.get("FTP_PORT", "21"))
GREETING = b"220 smallftpd 1.0.3 ready\r\n" if MODE != "other" else b"220 ProFTPD Server ready.\r\n"


def handle(c):
    f = c.makefile("rwb", buffering=0)
    try:
        c.settimeout(10)
        f.write(GREETING)
        while True:
            line = f.readline()
            if not line:
                break
            cmd = line.decode(errors="replace").strip()
            verb, _, arg = cmd.partition(" ")
            verb = verb.upper()
            if verb == "USER":
                f.write(b"331 Password required\r\n")
            elif verb == "PASS":
                f.write(b"230 Login successful\r\n")
            elif verb == "RETR":
                if MODE == "blanket" or (MODE in ("vuln", "other") and arg == "../../boot.ini"):
                    f.write(b"150 Data connection ready.\r\n")
                else:
                    f.write(b"550 Access denied\r\n")
            elif verb == "QUIT":
                f.write(b"221 Goodbye\r\n")
                break
            else:
                f.write(b"500 Unknown command\r\n")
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
