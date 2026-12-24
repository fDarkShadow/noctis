#!/usr/bin/env python3
"""IGEL OS mock (CVE-2025-34082): TLS connector on 30022/5900 + discovery on 30005/udp.

vuln     firmware 11.04.100; a PROXYCMD injection fetches the URL it names (only
         the scanner's curl/wget form is emulated, no shell runs).
patched  firmware 11.04.270; PROXYCMD is ignored.
IGEL_VERSION  overrides the announced firmware.
IGEL_DISCOVERY=off  no discovery reply (a server that is not IGEL).
"""
import os
import re
import socket
import ssl
import threading
import urllib.request

MODE = os.environ.get("IGEL_MODE", "patched")
VERSION = os.environ.get("IGEL_VERSION") or ("11.04.100" if MODE == "vuln" else "11.04.270")
DISCOVERY = os.environ.get("IGEL_DISCOVERY", "on") == "on"
TLS_PORTS = [int(p) for p in os.environ.get("IGEL_TLS_PORTS", "30022,5900").split(",")]
UDP_PORT = int(os.environ.get("IGEL_UDP_PORT", "30005"))


def discovery():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", UDP_PORT))
    while True:
        data, addr = sock.recvfrom(2048)
        if DISCOVERY and data.startswith(b"<igel_scan>"):
            sock.sendto(b"<igel_scan_resp><firmwareversion=<%s>></igel_scan_resp>" % VERSION.encode(), addr)


def handle(conn, ctx):
    try:
        conn.settimeout(10)
        with ctx.wrap_socket(conn, server_side=True) as tls:
            line = tls.recv(4096).decode("latin-1")
            m = re.search(r'^PROXYCMD PW_;.*curl -s -o /dev/null (http://\S+) \|\|', line)
            if MODE == "vuln" and m:
                urllib.request.urlopen(m.group(1), timeout=5).read()
    except OSError:
        pass


def listen(port, ctx):
    server = socket.create_server(("0.0.0.0", port))
    while True:
        conn, _ = server.accept()
        threading.Thread(target=handle, args=(conn, ctx), daemon=True).start()


if __name__ == "__main__":
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain("/certs/server.crt", "/certs/server.key")
    for tls_port in TLS_PORTS:
        threading.Thread(target=listen, args=(tls_port, context), daemon=True).start()
    discovery()
