#!/usr/bin/env python3
"""UDP DNS UPDATE mock for the BIND TSIG bypass check (CVE-2017-3143), no deps.

BIND3143_MODE:
  vuln     a signed UPDATE for the configured key 'local-ddns' is accepted without verifying the
           MAC: NOERROR with a signed TSIG record; unknown key names get NOTAUTH
  patched  the forged MAC is rejected: NOTAUTH, TSIG error BADSIG with an empty MAC
  echo     honeypot: answers every UPDATE NOERROR with a signed TSIG record, whatever the key
"""
import os
import socket

MODE = os.environ.get("BIND3143_MODE", "patched")
PORT = int(os.environ.get("DNS_PORT", "53"))
KEY = b"\x0alocal-ddns\x00"


def tsig_rr(key, orig_id, error, mac):
    alg = b"\x0bhmac-sha256\x00"
    rdata = (alg + b"\x00\x00" + b"\x00\x00\x00\x00" + b"\x01\x2c" + len(mac).to_bytes(2, "big")
             + mac + orig_id + error.to_bytes(2, "big") + b"\x00\x00")
    return key + b"\x00\xfa\x00\xff\x00\x00\x00\x00" + len(rdata).to_bytes(2, "big") + rdata


def build_response(q):
    if len(q) < 12 or (q[2] & 0x78) != 0x28:
        return None
    txid = q[0:2]
    # zone section: name, type, class
    i = 12
    while q[i] != 0:
        i += q[i] + 1
    zone = q[12:i + 5]
    key_end = i + 5
    j = key_end
    while q[j] != 0:
        j += q[j] + 1
    key = q[key_end:j + 1]
    known = key == KEY
    if MODE == "echo" or (MODE == "vuln" and known):
        rcode, rr = 0, tsig_rr(key, txid, 0, b"\x5a" * 32)
    elif MODE == "vuln":
        rcode, rr = 9, tsig_rr(key, txid, 17, b"")      # unknown key: NOTAUTH, BADKEY
    else:
        rcode, rr = 9, tsig_rr(key, txid, 16, b"")      # BADSIG
    hdr = txid + bytes([0xa8, rcode]) + b"\x00\x01\x00\x00\x00\x00\x00\x01"
    return hdr + zone + rr


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(65535)
        try:
            out = build_response(data)
        except IndexError:
            out = None
        if out:
            s.sendto(out, addr)


if __name__ == "__main__":
    main()
