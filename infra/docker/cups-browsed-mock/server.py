#!/usr/bin/env python3
# cups-browsed legacy browsing on UDP 631. vuln: an announcement "<type> <state> <uri> ..." makes it POST to the
# printer URI (only /printers/ and /classes/ are accepted). patched: the packet is ignored.
import os
import socket
import threading
import urllib.request
from urllib.parse import urlsplit

VULN = os.environ.get("CUPS_BROWSED_MODE", "patched") == "vuln"


def fetch(uri):
    try:
        req = urllib.request.Request(uri, data=b"\x02\x00\x00\x0b\x00\x00\x00\x01\x03",
                                     headers={"Content-Type": "application/ipp", "User-Agent": "CUPS/2.4.7"})
        urllib.request.urlopen(req, timeout=5).read(1024)
    except Exception:
        pass


sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("0.0.0.0", 631))
while True:
    data, _ = sock.recvfrom(4096)
    parts = data.decode("latin-1").split()
    if not VULN or len(parts) < 3:
        continue
    url = urlsplit(parts[2])
    if url.scheme in ("http", "ipp") and url.path.startswith(("/printers/", "/classes/")):
        threading.Thread(target=fetch, args=(parts[2].replace("ipp://", "http://", 1),), daemon=True).start()
