#!/usr/bin/env python3
"""UDP SIP mock for Asterisk AST-2011-011 (CVE-2011-2536), no deps.

vuln:    answers a REGISTER for an unknown user with "100 Trying" (interim response).
patched: answers the same request with a uniform "401 Unauthorized" (no enumeration).
"""
import os
import re
import socket

VULN = os.environ.get("ASTERISK_MODE", "patched") == "vuln"
PORT = int(os.environ.get("SIP_PORT", "5060"))


def hdr(req, name):
    m = re.search(rb"^" + name + rb":[ \t]*(.*?)\r?$", req, re.M | re.I)
    return m.group(1) if m else b""


def reply(req, line):
    out = [line, b"Via: " + hdr(req, b"Via"), b"From: " + hdr(req, b"From"),
           b"To: " + hdr(req, b"To") + b";tag=as6151ad25",
           b"Call-ID: " + hdr(req, b"Call-ID"), b"CSeq: " + hdr(req, b"CSeq"),
           b"Server: Asterisk PBX 1.8.4", b"Content-Length: 0"]
    return b"\r\n".join(out) + b"\r\n\r\n"


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(65535)
        if not data.startswith(b"REGISTER "):
            continue
        s.sendto(reply(data, b"SIP/2.0 100 Trying" if VULN else b"SIP/2.0 401 Unauthorized"), addr)


if __name__ == "__main__":
    main()
