#!/usr/bin/env python3
"""UDP mock of the Netcore / Netis igdmptd backdoor on UDP 53413 (CVE-2025-34117).

Wire format (EDB-43387, Metasploit netcore_udp_53413_backdoor): every datagram
is 8 header bytes + an ASCII payload. Replies start with 00 00 00 05 ...

NETIS_MODE:
  vuln          locked at start; "netcore" unlocks it ("Login successed!"), then
                every payload is a shell command. Only `echo <word>` with shell
                arithmetic $((a+b)) is emulated (nothing is executed for real).
  vuln_unlocked already unlocked (a router a previous scan or attacker logged into):
                "netcore" itself is run as a command -> "sh: netcore: not found",
                so the login reply has no "Login successed" (the NASL misses it).
  vuln_nomath   like vuln, but the shell has no $((...)) arithmetic (cut-down
                busybox ash): only the quote-removal fallback proof works.
  vuln_noexec   login accepted, but commands only return a shell error: only
                the "Login successed" (QoD 75) branch can fire.
  patched       a plain UDP reflector on the same port (no backdoor): echoes every
                datagram back, the worst case for reflection false positives.
"""
import os
import re
import socket

MODE = os.environ.get("NETIS_MODE", "patched")
PORT = int(os.environ.get("NETIS_PORT", "53413"))

HDR_OK = b"\x00\x00\x00\x05\x00\x01\x00\x00\x00\x00\x00\x00"
HDR_AGAIN = b"\x00\x00\x00\x05\x00\x02\x00\x00\x00\x00\x00\x00"
ECHO_ARITH = re.compile(r"^echo ([A-Za-z]*)\$\(\((\d+)\+(\d+)\)\)([A-Za-z]*)$")
ECHO_QUOTED = re.compile(r"^echo ([A-Za-z0-9]*)''([A-Za-z0-9]*)$")


def run_shell(cmd: str) -> bytes:
    if MODE == "vuln_noexec":
        return b"sh: syntax error\n"
    m = ECHO_ARITH.match(cmd)
    if m:
        if MODE == "vuln_nomath":
            return b"sh: arithmetic syntax error\n"
        return f"{m.group(1)}{int(m.group(2)) + int(m.group(3))}{m.group(4)}\n".encode()
    m = ECHO_QUOTED.match(cmd)
    if m:
        return f"{m.group(1)}{m.group(2)}\n".encode()
    word = cmd.split(" ", 1)[0] if cmd else ""
    return f"sh: {word}: not found\n".encode()


def main():
    unlocked = MODE == "vuln_unlocked"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(65535)
        if not MODE.startswith("vuln"):
            s.sendto(data, addr)  # patched: dumb reflector
            continue
        if len(data) < 8:
            s.sendto(HDR_OK + b"Login:", addr)
            continue
        payload = data[8:].rstrip(b"\x00").decode("latin-1")
        if not unlocked:
            if payload == "netcore":
                unlocked = True
                s.sendto(HDR_OK + b"Login successed!\r\n", addr)
            else:
                s.sendto(HDR_OK + b"Login:", addr)
            continue
        s.sendto(HDR_AGAIN + run_shell(payload), addr)


if __name__ == "__main__":
    main()
