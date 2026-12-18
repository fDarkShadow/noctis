#!/usr/bin/env python3
"""Jenkins auto discovery (UDP 33848) mock.

JENKINS_UDP_MODE:
  vuln     / answers a datagram with the <hudson> auto discovery XML (version 2.426.1)
  patched  / answers nothing
  other    / answers every datagram with "NO" (a different UDP service)
  partial  / XML with <hudson>< but no <server-id>
"""
import os
import socket

MODE = os.environ.get("JENKINS_UDP_MODE", "patched")
PORT = int(os.environ.get("JENKINS_UDP_PORT", "33848"))

XML = (b'<hudson><version>2.426.1</version><url>http://jenkins.example/</url><server-id>'
       b'0a1b2c3d4e5f60718293a4b5c6d7e8f9</server-id><slave-port>50000</slave-port></hudson>')


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        _, addr = s.recvfrom(65535)
        if MODE == "vuln":
            s.sendto(XML, addr)
        elif MODE == "partial":
            s.sendto(b"<hudson><version>2.426.1</version></hudson>", addr)
        elif MODE == "other":
            s.sendto(b"NO", addr)


if __name__ == "__main__":
    main()
