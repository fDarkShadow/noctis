#!/usr/bin/env python3
"""NTP mode 6 (control) mock for remote-banner (version-by-banner) feeds.

UDP only. Answers a READVAR request (mode 6, opcode 2, association 0) with the system variables of an
ntpd, whose `version` variable is $NTP_VERSION_STRING, e.g. "ntpd 4.2.8p15@1.3728-o Fri Jan  1 00:00:00 UTC 2021 (1)".
NTP_VERSION_STRING unset or empty = an ntpd that restricts control queries (`noquery`): no reply at all.
Every other packet is ignored.

NTP_VERSION_STRING  value of the `version` variable
NTP_PORT            listening port (default 123)
"""
import os
import socket

PORT = int(os.environ.get("NTP_PORT", "123"))
VERSION = os.environ.get("NTP_VERSION_STRING", "")


def build_reply(req):
    data = ('version="%s", processor="x86_64", system="Linux/5.10.0", leap=0, stratum=2, '
            'precision=-23, rootdelay=1.234, rootdisp=2.345, peer=12345, tc=6, mintc=3' % VERSION).encode()
    # li_vn_mode (VN echoed, mode 6), response bit + opcode, sequence, status, association 0, offset 0, count
    head = bytes([(req[0] & 0x38) | 0x06, 0x80 | (req[1] & 0x1F)]) + req[2:4]
    head += b"\x06\x14" + b"\x00\x00" + b"\x00\x00" + len(data).to_bytes(2, "big")
    return head + data + b"\x00" * ((-len(data)) % 4)


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(65535)
        if VERSION and len(data) >= 12 and data[0] & 0x07 == 6 and data[1] & 0x1F == 2:
            s.sendto(build_reply(data), addr)


if __name__ == "__main__":
    main()
