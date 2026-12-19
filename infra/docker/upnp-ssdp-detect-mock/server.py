#!/usr/bin/env python3
"""UPnP / SSDP responder mock (UDP 1900).

UPNP_MODE:
  vuln     answers an M-SEARCH with an SSDP "200 OK" (ST, USN, LOCATION, SERVER)
  patched  no reply
  echo     reflector: sends the request back unchanged
  http     replies with an HTTP 200 that carries no SSDP header
"""
import os
import socket

MODE = os.environ.get("UPNP_MODE", "patched")
PORT = int(os.environ.get("UPNP_PORT", "1900"))

SSDP = (
    "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nEXT:\r\n"
    "LOCATION: http://192.0.2.1:5000/rootDesc.xml\r\n"
    "SERVER: Linux/3.10 UPnP/1.1 MiniUPnPd/2.1\r\n"
    "ST: upnp:rootdevice\r\nUSN: uuid:00000000-0000-0000-0000-000000000000::upnp:rootdevice\r\n\r\n"
)


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(65535)
        if MODE == "echo":
            s.sendto(data, addr)
        elif data.startswith(b"M-SEARCH"):
            if MODE == "vuln":
                s.sendto(SSDP.encode(), addr)
            elif MODE == "http":
                s.sendto(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", addr)


if __name__ == "__main__":
    main()
