#!/usr/bin/env python3
"""DNS-over-TCP mock for the zone transfer (AXFR) test — TCP 53.

DNSX_MODE:
  vuln     transfers the zones it hosts (example.test and 0.0.127.in-addr.arpa) to anyone, REFUSES the rest
  patched  answers PTR queries but REFUSES every AXFR (transfers restricted)
  always   honeypot: answers every AXFR with a transfer, whatever the zone (must stay clean: control)
  silent   accepts the connection and never answers
"""
import os
import socketserver

MODE = os.environ.get("DNSX_MODE", "vuln")
PORT = int(os.environ.get("DNSX_PORT", "53"))
ZONES = {"example.test", "0.0.127.in-addr.arpa"}
PTR_NAME = "ns1.example.test"


def enc(name):
    return b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0"


def parse_q(msg):
    pos, labels = 12, []
    while msg[pos]:
        n = msg[pos]
        labels.append(msg[pos + 1:pos + 1 + n].decode())
        pos += 1 + n
    qtype = int.from_bytes(msg[pos + 1:pos + 3], "big")
    return ".".join(labels).lower(), qtype, msg[12:pos + 5]


def reply(msg, rcode, answers=b"", count=0):
    name, qtype, question = parse_q(msg)
    hdr = msg[:2] + (0x8400 | rcode).to_bytes(2, "big") + b"\0\1" + count.to_bytes(2, "big") + b"\0\0\0\0"
    return hdr + question + answers


def rr(name_ptr, rtype, rdata):
    return name_ptr + rtype.to_bytes(2, "big") + b"\0\1" + b"\0\0\x0e\x10" + len(rdata).to_bytes(2, "big") + rdata


def build(msg):
    name, qtype, _ = parse_q(msg)
    if qtype == 12:
        if name == "1.0.0.127.in-addr.arpa":
            return reply(msg, 0, rr(b"\xc0\x0c", 12, enc(PTR_NAME)), 1)
        return reply(msg, 3)
    if qtype == 252:
        if MODE == "patched" or not (MODE == "always" or name in ZONES):
            return reply(msg, 5)
        soa = enc("ns1." + name) + enc("hostmaster." + name) + bytes(20)
        ans = rr(b"\xc0\x0c", 6, soa) + rr(b"\xc0\x0c", 2, enc("ns1." + name)) + rr(b"\xc0\x0c", 6, soa)
        return reply(msg, 0, ans, 3)
    return reply(msg, 4)


class H(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(8)
        try:
            while True:
                head = self.request.recv(2)
                if len(head) < 2:
                    return
                n = int.from_bytes(head, "big")
                msg = b""
                while len(msg) < n:
                    chunk = self.request.recv(n - len(msg))
                    if not chunk:
                        return
                    msg += chunk
                if MODE == "silent":
                    continue
                out = build(msg)
                self.request.sendall(len(out).to_bytes(2, "big") + out)
        except (OSError, IndexError):
            return


class S(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    S(("0.0.0.0", PORT), H).serve_forever()
