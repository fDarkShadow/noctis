#!/usr/bin/env python3
"""Mock for the CVE 2026 tests of lot 581.

L581_PRODUCT: payping | sonaar | navmenu | openl | kerberos
L581_MODE:    vuln | patched
L581_VARIANT: "" | other (another product on the same paths) | echo (reflects the request)
              | empty (sonaar: every query answers "") | noproof (WordPress: only the readme)
L581_PREFIX:  sub-directory of the install, e.g. /wordpress
"""
import json
import os
import re
import struct
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

PRODUCT = os.environ.get("L581_PRODUCT", "payping")
VULN = os.environ.get("L581_MODE", "patched") == "vuln"
VARIANT = os.environ.get("L581_VARIANT", "")
PREFIX = os.environ.get("L581_PREFIX", "")

# product -> (slug, readme file, title, last affected version, fixed version)
PLUGINS = {
    "payping": ("woo-payping-gateway", "readme.txt", "PayPing Gateway For Woocommerce", "4.8.0", "4.8.1"),
    "sonaar": ("mp3-music-player-by-sonaar", "README.txt",
               "MP3 Audio Player – Music Player, Podcast Player & Radio by Sonaar", "5.17.1", "5.17.2"),
    "navmenu": ("noakes-menu-manager", "readme.txt", "Nav Menu Manager", "3.2.7.1", "3.2.7.2"),
}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", extra=()):
        body = body.encode()
        self.close_connection = True
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        for name, value in extra:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if VARIANT == "echo":
            self._send(200, "<html><body>You asked for %s</body></html>" % unquote(self.path))
        elif PRODUCT == "kerberos":
            self._kerberos(url.path)
        elif PRODUCT == "openl":
            self._openl(url.path)
        else:
            self._wordpress(url.path, query)

    def _wordpress(self, path, query):
        slug, readme, title, last, fixed = PLUGINS[PRODUCT]
        if VARIANT == "other":
            title = "Another Plugin"
        if VARIANT == "empty":
            self._send(200, '""', "application/json; charset=UTF-8")
        elif path == "%s/wp-content/plugins/%s/%s" % (PREFIX, slug, readme):
            version = last if VULN else fixed
            self._send(200, "=== %s ===\nStable tag: %s\n" % (title, version), "text/plain")
        elif path != PREFIX + "/" or VARIANT in ("other", "noproof"):
            self._send(404, "Not found")
        elif PRODUCT == "sonaar" and query.get("load") == ["playlist.json"]:
            if not VULN and "audio_meta_field" in query:
                self._send(403, '{"success":false,"data":{"message":"Invalid audio meta source."}}',
                           "application/json; charset=UTF-8")
            else:
                self._send(200, '""', "application/json; charset=UTF-8")
        elif PRODUCT == "navmenu" and "s" in query:
            # A search widget running the shortcode: print_r of the wp_nav_menu() arguments.
            searched = query["s"][0]
            found = re.fullmatch(r"\[nmm_menu theme_location=(\w+) fallback_cb=print_r\]", searched)
            out = ""
            if VULN and found:
                out = ("Array\n(\n    [menu] => \n    [fallback_cb] => print_r\n"
                       "    [theme_location] => %s\n)\n" % found.group(1))
            self._send(200, '<html><aside class="widget-area">%s<input value="%s"></aside></html>'
                       % (out, searched.replace('"', "&quot;")))
        else:
            self._send(200, "<html><body>WordPress</body></html>")

    def _openl(self, path):
        marker = PREFIX + "/faces/pages/public/tableEditor/ajax/"
        found = re.fullmatch(r"toString\(\)\.substring\(0,0\)\.concat\('NOCTIS'\)\.concat\((\d+)\*(\d+)\)",
                             unquote(path[len(marker):])) if path.startswith(marker) else None
        if VULN and found and VARIANT != "other":
            self._send(200, "NOCTIS%d" % (int(found.group(1)) * int(found.group(2))))
        else:
            self._send(200, "<!DOCTYPE html><html><title>OpenL Studio</title></html>")

    def _kerberos(self, path):
        if path != "/ws" or self.headers.get("Upgrade", "").lower() != "websocket":
            self._send(404, '{"message":"not found"}', "application/json")
        elif not VULN:
            self._send(401, '{"code":401,"message":"cookie token is empty"}', "application/json",
                       [("Www-Authenticate", "JWT realm=kerberosio")])
        else:
            self.send_response(101, "Switching Protocols")
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", "noctis-mock")
            self.end_headers()
            self.close_connection = True
            self.connection.settimeout(10)
            head = self.rfile.read(2)
            if len(head) < 2:
                return
            length = head[1] & 0x7F
            mask = self.rfile.read(4)
            data = bytes(b ^ mask[i % 4] for i, b in enumerate(self.rfile.read(length)))
            message = json.loads(data)
            if VARIANT == "other":
                # A WebSocket that echoes what it receives.
                reply = data
            elif message.get("message_type") == "hello":
                reply = (json.dumps({
                    "client_id": message["client_id"], "message_type": "hello-back",
                    "message": {"message": "Hello %s!" % message["message"]["client_id"]},
                }, separators=(",", ":")) + "\n").encode()
            else:
                return
            size = bytes([len(reply)]) if len(reply) < 126 else b"\x7e" + struct.pack(">H", len(reply))
            self.wfile.write(b"\x81" + size + reply)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
