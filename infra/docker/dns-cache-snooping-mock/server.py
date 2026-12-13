#!/usr/bin/env python3
"""DNS cache snooping mock (UDP 53, no deps).

DNSSNOOP_MODE:
  vuln     recursive resolver with a cache: a recursive query is resolved and cached, a non-recursive
           query is answered from the cache only (no answer record when the name was never requested)
  patched  recursive queries are answered, non-recursive ones are REFUSED
  echo     answers every query (also the random control name) with an answer record
"""
import os
import socket

MODE = os.environ.get("DNSSNOOP_MODE", "patched")
PORT = int(os.environ.get("DNS_PORT", "53"))
CACHE = set()


def question_end(q):
    i = 12
    while i < len(q) and q[i] != 0:
        i += q[i] + 1
    return i + 5


def build(query):
    qend = question_end(query)
    question = query[12:qend]
    rd = query[2] & 1
    txid = query[0:2]
    answer = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x01\x00\x00\x04\xc0\x00\x02\x01"
    if MODE == "echo":
        return txid + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + question + answer
    if MODE == "patched" and not rd:
        return txid + b"\x80\x85\x00\x01\x00\x00\x00\x00\x00\x00" + question  # REFUSED
    if rd:
        CACHE.add(question)
        return txid + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + question + answer
    if question in CACHE:
        return txid + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + question + answer
    return txid + b"\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00" + question  # NOERROR, no answer


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(4096)
        if len(data) < 17:
            continue
        s.sendto(build(data), addr)


if __name__ == "__main__":
    main()
