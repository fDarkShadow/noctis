#!/usr/bin/env python3
"""Delta DIAEnergie CEBC service (CVE-2024-4548).

CEBC_MODE:
  vuln     / 1.10.1.8610, runs the WAITFOR DELAY injected in RecalculateHDMWYC
  patched  / 1.10.1.9000, same error reply without running it
  vendorfix / 1.10.01.004, same
  echo     / repeats every message (catch-all control)
  slow     / affected version, every RecalculateHDMWYC reply is late (slow server control)
  v1110     / reports 1.11.00.002 (last release with the CVE-2025-57701/57702 XSS)
  fixed1111 / reports 1.11.01.001
  other    / another service that answers a fixed line
"""
import os
import re
import socket
import threading
import time

MODE = os.environ.get("CEBC_MODE", "patched")
PORT = int(os.environ.get("CEBC_PORT", "928"))


def reply(msg):
    if MODE == "echo":
        return msg
    if MODE == "other":
        return "220 ready"
    if msg == "Who is it?":
        return "DIAEnergie " + {"patched": "1.10.1.9000", "vendorfix": "1.10.01.004",
                               "v1110": "1.11.00.002", "fixed1111": "1.11.01.001"}.get(MODE, "1.10.1.8610")
    if msg.startswith("RecalculateHDMWYC"):
        fields = msg.split("~")
        if len(fields) != 4:
            return "Command Error!2026-01-01 00:00:00"
        m = re.search(r"WAITFOR DELAY '0:0:(\d+)'", fields[3])
        if MODE == "slow":
            time.sleep(6)
        elif MODE == "vuln" and m:
            time.sleep(int(m.group(1)))
        return "RecalculateHDMWYC Fail! The expression has too many closing parentheses."
    return ""


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(2048)
        out = reply(data.decode("latin-1")) if data else ""
        if out:
            c.sendall(out.encode("latin-1"))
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
