#!/usr/bin/env python3
"""UDP SIP mock for Asterisk guest access, no deps.

AST_GUEST_MODE:
  vuln     answers an INVITE from an unknown caller with "404 Not Found" (guest allowed), Server: Asterisk
  patched  answers the same INVITE with "401 Unauthorized"
  trying   vuln-like but answers "100 Trying" first
  foreign  answers 404 Not Found from a proxy that is not Asterisk (must not match)
"""
import os
import re
import socket

MODE = os.environ.get("AST_GUEST_MODE", "patched")
PORT = int(os.environ.get("SIP_PORT", "5060"))


def hdr(req, name):
    m = re.search(rb"^" + name + rb":[ \t]*(.*?)\r?$", req, re.M | re.I)
    return m.group(1) if m else b""


def reply(req, line, server):
    out = [line, b"Via: " + hdr(req, b"Via"), b"From: " + hdr(req, b"From"),
           b"To: " + hdr(req, b"To") + b";tag=as6151ad25",
           b"Call-ID: " + hdr(req, b"Call-ID"), b"CSeq: " + hdr(req, b"CSeq"),
           server, b"Content-Length: 0"]
    return b"\r\n".join(out) + b"\r\n\r\n"


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(65535)
        if not data.startswith(b"INVITE "):
            continue
        srv = b"Server: Asterisk PBX 1.8.4"
        if MODE == "patched":
            line = b"SIP/2.0 401 Unauthorized"
        elif MODE == "trying":
            line = b"SIP/2.0 100 Trying"
        elif MODE == "foreign":
            line, srv = b"SIP/2.0 404 Not Found", b"Server: OpenSIPS (3.1)"
        else:
            line = b"SIP/2.0 404 Not Found"
        s.sendto(reply(data, line, srv), addr)


if __name__ == "__main__":
    main()
