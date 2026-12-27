#!/usr/bin/env python3
"""Sitepact Klaviyo CF7, Slider Revolution, Booking Ultra Pro (LOT_PRODUCT) and a Havoc C2 listener."""
import os
import socket
import struct
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse
from mocklib import serve

VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT_PRODUCT", "")
# LOT_VARIANT: subdir, other (another product), catchall, asset (revslider script only),
# hardened (Havoc listener that registers agents but never opens their sockets)
VARIANT = os.environ.get("LOT_VARIANT", "")
OOB_GATEWAY = os.environ.get("OOB_GATEWAY", "")  # where documentation addresses (192.0.2.x) lead
BASE = "/blog" if VARIANT == "subdir" else ""
# AES-256-CTR keystream of the all-zero key and IV
KEYSTREAM = bytes.fromhex("dc95c078a2408989ad48a21492842087530f8afbc74536b9a963b4f1c4cb738bcea7403d4d606b6e074ec5d3baf39d18726003ca37a62a74d1a2f58e7506358edd4ab1284d4ae17b41e85924470c36f74741cbe181bb7f30617c1de3ab0c3a1fd0c48f7321a82d376095ace0419167a0bcaf49b0c0cea62de6bc1c66545e1dadabfa77cd6e85da245fb0bdc5e52cfc29ba0ae1ab2837e0f36387b70e931760124362c2bb66d8f4b137fce8342c9cd386a1144296e27268a8e50df537a805d579bb21ebbdf357ed34bf58b5837150ddcaf362225e620a6070ac5ef529fb522466768b78c04b54e51ef5fa07e506a35fc6b0b710249c8626e1a96ad57828d7be2e")

READMES = {
    "sitepact": ("sitepact-klaviyo-contact-form-7", "Sitepact's Contact Form 7 Extension For Klaviyo",
                 "5.3.1", "3.0.0"),
    "booking": ("booking-ultra-pro", "Booking Ultra Pro Appointments Booking Calendar Plugin", "1.1.13", "1.1.14"),
}


def revslider_page():
    ver = "6.6.20" if VULN else "6.7.0"
    name = "Another Slider" if VARIANT == "other" else "Slider Revolution"
    meta = '<meta name="generator" content="Powered by %s %s - responsive slider plugin."/>' % (name, ver)
    script = ('<script src="/wp-content/plugins/revslider/public/assets/js/rs6.min.js?ver=%s"></script>' % ver)
    if VARIANT == "asset":
        meta = ""
    elif VARIANT == "other":
        script = '<script src="/wp-content/plugins/other/js/swiper.min.js?ver=5.4.5"></script>'
    return "<html><head>%s</head><body>%s</body></html>" % (meta, script)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        for key, value in headers:
            self.send_header(key, value)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _decoy(self):
        headers = [] if VARIANT == "other" or not VULN else [("X-Havoc", "true")]
        self._send(404, "<html><head><title>404 Not Found</title></head></html>", headers=headers)

    def do_GET(self):
        if PRODUCT == "havoc":
            return self._decoy()
        path = urlparse(self.path).path
        if VARIANT == "catchall":
            return self._send(200, "<html><body>Welcome</body></html>")
        if not path.startswith(BASE + "/"):
            return self._send(404, "Not found")
        path = path[len(BASE):]
        if PRODUCT == "revslider" and path == "/":
            return self._send(200, revslider_page())
        if PRODUCT in READMES:
            slug, title, vuln, fixed = READMES[PRODUCT]
            if VARIANT == "other":
                title = "Another Plugin"
            if path == "/wp-content/plugins/%s/readme.txt" % slug:
                return self._send(200, "=== %s ===\nStable tag: %s\n" % (title, vuln if VULN else fixed),
                                  "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if PRODUCT != "havoc" or VARIANT == "other" or not VULN or len(data) < 20:
            return self._decoy()
        magic, agent, command = struct.unpack(">III", data[4:16])
        if magic != 0xDEADBEEF:
            return self._decoy()
        if command == 99:  # registration: the reply is the agent id
            return self._send(200, struct.pack("<I", agent), "application/octet-stream")
        if command == 2540 and VARIANT != "hardened":
            self._socket(bytes(a ^ b for a, b in zip(data[20:], KEYSTREAM)))
        self._send(200, b"", "application/octet-stream")

    def _socket(self, plain):
        """Replay the socket open + write frames of a COMMAND_SOCKET callback."""
        try:
            size = struct.unpack(">I", plain[:4])[0]
            opening = plain[4:4 + size]
            sub, _, _, _, addr, port = struct.unpack(">IIIIII", opening[:24])
            write = plain[4 + size + 8 + 4:]
            length = struct.unpack(">I", write[16:20])[0]
            payload = write[20:20 + length]
            host = socket.inet_ntoa(struct.pack("<I", addr))
            if host.startswith("192.0.2.") and OOB_GATEWAY:
                host = OOB_GATEWAY
            if sub != 16:
                return
            with socket.create_connection((host, port), timeout=5) as conn:
                conn.sendall(payload)
                conn.recv(1024)
        except (OSError, struct.error):
            pass


if __name__ == "__main__":
    serve(Handler, HTTPServer)
