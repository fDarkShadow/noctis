#!/usr/bin/env python3
# mbNET.mini / REX 100: web server (/tmp) and confnet UDP service on 25353.
# REX_MODE: vuln, patched (2.3.1), versiononly (commands ignored, /tmp closed),
# noaccounts (/tmp open, no /tmp/httpd), other (another device), catchall (same hosts file for any path),
# passwd (returns /etc/passwd for any path).
import os, re, socket, struct, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("REX_MODE", "patched")
SERIAL = b"39158600015623"
FW = b"2.3.1" if MODE == "patched" else b"2.2.13"
NAME = b"OpenWrt" if MODE == "other" else b"mbNETmini     miro"
HOSTS = (b"# V1\n# Do not remove the following line, or various programs\n# that require network functionality will fail.\n"
         b"127.0.0.1       localhost\n192.168.0.100     " + NAME + b"\n192.168.0.200     gateway\n")
ACCOUNTS = b"/cgi-bin/protect:MBCL:$1$mockmock$AAAAAAAAAAAAAAAAAAAAAA\n/cgi-bin/control:remote:$1$mockmock$BBBBBBBBBBBBBBBBBBBBBB\n"
PASSWD = b"root:x:0:0:root:/root:/bin/sh\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "passwd":
            return self._send(200, PASSWD)
        if MODE == "catchall":
            return self._send(200, HOSTS)
        opened = MODE in ("vuln", "noaccounts", "other")
        if self.path == "/tmp/hosts" and opened:
            return self._send(200, HOSTS)
        if self.path == "/tmp/httpd" and MODE == "vuln":
            return self._send(200, ACCOUNTS)
        if self.path.startswith("/tmp/") and not opened:
            return self._send(401, b"Unauthorized")
        self._send(404, b"Not found")


def reply(data):
    return struct.pack("!H", len(data)) + data


def confnet():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", 25353))
    while True:
        msg, peer = s.recvfrom(2048)
        # The device answers on UDP 25352, whatever the sender's port. Behind a container
        # port forwarder the sender is not loopback and only its own port is reachable.
        dest = (peer[0], 25352) if peer[0].startswith("127.") else peer
        if MODE in ("other", "catchall", "passwd") or len(msg) < 4 or struct.unpack("!H", msg[:2])[0] != len(msg) - 2:
            continue
        cmd = msg[2:4]
        if cmd == b"\x01\x03":
            s.sendto(reply(SERIAL), dest)
        elif cmd == b"\x01\x05":
            s.sendto(reply(FW), dest)
        elif cmd == b"\x21\x02" and MODE in ("vuln", "noaccounts"):
            serial, _, command = msg[4:].partition(b"\x00")
            m = re.fullmatch(rb"echo NOCTIS\$\(\((\d+)\*(\d+)\)\)", command)
            if serial == SERIAL and m:
                s.sendto(reply(b"NOCTIS%d\n" % (int(m[1]) * int(m[2]))), dest)


if __name__ == "__main__":
    threading.Thread(target=confnet, daemon=True).start()
    serve(Handler, HTTPServer)
