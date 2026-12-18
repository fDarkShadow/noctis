#!/usr/bin/env python3
"""Hudson CI auto-discovery (UDP 33848) mock.

Consumer: hudson/hudson-autodiscovery-detect.

HUDSON_MODE:
  vuln     answers a datagram with the Hudson XML document
  patched  drops every datagram (no reply)
  jenkins  answers with the Jenkins variant (carries <server-id>)
  echo     sends the datagram back unchanged
  other    answers with an unrelated XML document
"""
import os
import socket

MODE = os.environ.get("HUDSON_MODE", "patched")
PORT = int(os.environ.get("HUDSON_PORT", "33848"))
HUDSON = b"<hudson><version>1.395</version><url>http://hudson.example.net:8080/</url><slave-port>0</slave-port></hudson>"
JENKINS = b"<hudson><version>2.440.1</version><url>http://jenkins.example.net:8080/</url><server-id>0123456789abcdef</server-id><slave-port>0</slave-port></hudson>"


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(4096)
        if MODE == "vuln":
            s.sendto(HUDSON, addr)
        elif MODE == "jenkins":
            s.sendto(JENKINS, addr)
        elif MODE == "echo":
            s.sendto(data, addr)
        elif MODE == "other":
            s.sendto(b"<note>hello</note>", addr)


if __name__ == "__main__":
    main()
