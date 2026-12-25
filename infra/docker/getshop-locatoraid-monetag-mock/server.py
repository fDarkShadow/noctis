#!/usr/bin/env python3
"""WordPress sites with one plugin each: GetShop, Locatoraid, PlainInventory, Monetag or PowerPack Pro."""
import base64
import hashlib
import json
import os
import random
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, quote, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("GLM_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("GLM_PRODUCT", "")
VARIANT = os.environ.get("GLM_VARIANT", "")

READMES = {
    "getshop-ecommerce": ("readme.txt", "GetShop ecommerce", "1.3", "1.4"),
    "locatoraid": ("readme.txt", "Locatoraid Store Locator", "3.9.50", "3.9.51"),
    # 3.1.7 shipped with its Stable tag left at 3.1.6: only the changelog names it.
    "z-inventory-manager": ("readme.txt", "PlainInventory - Inventory Management Plugin", "3.1.6", "3.1.7"),
    "monetag-official": ("README.txt", "Monetag Official Plugin", "1.1.3", "1.1.4"),
    "powerpack-elements": ("readme.txt", "PowerPack Pro for Elementor", "2.10.6", "2.10.7"),
}
LOCA_KEY = hashlib.sha1(b"mock-locatoraid-key").hexdigest().encode()


def readme():
    _, name, old, new = READMES[PRODUCT]
    stable = old if VULN or PRODUCT == "z-inventory-manager" else new
    log = [old] if VULN else [old, new]
    return "=== %s ===\nStable tag: %s\n\n== Changelog ==\n\n%s" % (name, stable, "".join("= %s =\n* x\n" % v for v in log))


def php(value):
    if isinstance(value, int):
        return "i:%d;" % value
    return 's:%d:"%s";' % (len(value), value)


def serialize(data):
    out = ""
    for k, v in data.items():
        out += php(k) + (v[1] if isinstance(v, tuple) else php(v))
    return "a:%d:{%s}" % (len(data), out)


def unserialize(text):
    """The flat arrays these sessions use; an object is kept as its raw text."""
    if not re.fullmatch(r"a:\d+:\{.*\}", text, re.S):
        return None
    data, rest = {}, text[text.index("{") + 1:-1]
    token = re.compile(r's:\d+:"([^"]*)";(?:i:(\d+);|s:\d+:"([^"]*)";|(O:8:"stdClass":1:\{s:1:"n";s:8:"[^"]{8}";\}))')
    while rest:
        m = token.match(rest)
        if not m:
            return None
        k, i, s, o = m.groups()
        data[k] = int(i) if i is not None else (("o", o) if o else s)
        rest = rest[m.end():]
    return data


def xor_encode(plain):
    rand = hashlib.sha1(str(random.random()).encode()).hexdigest().encode()
    raw = bytearray()
    for i, c in enumerate(plain.encode()):
        r = rand[i % len(rand)]
        raw += bytes([r, r ^ c])
    return base64.b64encode(bytes(b ^ LOCA_KEY[i % len(LOCA_KEY)] for i, b in enumerate(raw))).decode()


def xor_decode(value):
    try:
        raw = base64.b64decode(value)
    except ValueError:
        return ""
    raw = bytes(b ^ LOCA_KEY[i % len(LOCA_KEY)] for i, b in enumerate(raw))
    return bytes(raw[i] ^ raw[i + 1] for i in range(0, len(raw) - 1, 2)).decode("latin-1")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def cookie(self, name):
        m = re.search(r"(?:^|;\s*)%s=([^;]*)" % name, self.headers.get("Cookie", ""))
        return unquote(m.group(1)) if m else None

    def locatoraid(self):
        value, data = self.cookie("hc_session_hc"), None
        if value is not None:
            plain = xor_decode(value)
            if VULN:
                data = unserialize(plain)
            else:
                try:
                    data = json.loads(plain)
                except ValueError:
                    data = None
        headers = []
        keys = ("session_id", "ip_address", "user_agent", "last_activity")
        if not isinstance(data, dict) or not all(k in data for k in keys):
            if value is not None:
                headers.append(("Set-Cookie", "hc_session_hc=a%3A0%3A%7B%7D; Max-Age=0"))
            data = {"session_id": hashlib.md5(os.urandom(8)).hexdigest(), "ip_address": "127.0.0.1",
                    "user_agent": "", "last_activity": int(time.time()), "user_data": ""}
        elif data["last_activity"] + 300 >= int(time.time()):
            data = None
        else:
            data["last_activity"] = int(time.time())
        if data is not None:
            plain = serialize(data) if VULN else json.dumps(data)
            headers.append(("Set-Cookie", "hc_session_hc=" + quote(xor_encode(plain), safe="")))
        self._send(200, '<div class="hc-app-container" id="hc-app">Locations</div>', headers=headers)

    def plaininventory(self):
        root = "/home/site/public_html" if VARIANT == "custompath" else "/var/www/html"
        key = hashlib.md5((root + "/wp-content/plugins/z-inventory-manager/pw1/session.php").encode()).hexdigest()
        value, data = self.cookie("pw1_session"), None
        if value is not None:
            # WordPress adds slashes to cookies before the plugin reads them.
            slashed = value.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"')
            body, mac = slashed[:-32], slashed[-32:]
            if hashlib.md5((body + key).encode()).hexdigest() == mac:
                data = unserialize(value[:-32]) if VULN else json.loads(value[:-32] or "null")
        headers = []
        keys = ("session_id", "ip_address", "user_agent", "last_activity")
        if not isinstance(data, dict) or not all(k in data for k in keys):
            if value is not None:
                headers.append(("Set-Cookie", "pw1_session=a%3A0%3A%7B%7D; Max-Age=0"))
            data = {"session_id": hashlib.md5(os.urandom(8)).hexdigest(), "last_activity": int(time.time()),
                    "user_data": ""}
        elif data["last_activity"] + 300 >= int(time.time()):
            data = None
        else:
            data["last_activity"] = int(time.time())
        if data is not None:
            text = serialize(data) if VULN else json.dumps(data, separators=(",", ":"))
            signed = text + hashlib.md5((text + key).encode()).hexdigest()
            headers.append(("Set-Cookie", "pw1_session=" + quote(signed, safe="")))
        self._send(200, '<div class="wrap"><div id="pw1">PlainInventory</div></div>', headers=headers)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query, keep_blank_values=True)
        if VARIANT == "opml":  # a server that answers the same document everywhere
            return self._send(200, '<a href="?page=ge-settings&tab=about"></a><opml version="1.0"></opml>')
        if VARIANT == "redirect":  # a server that redirects every request to the settings page
            return self._send(302, headers=[("Location", "/wp-admin/admin.php?page=monetag")])
        if VARIANT == "other" or PRODUCT not in READMES:
            return self._send(200, "<html><body>Welcome</body></html>") if url.path == "/" else self._send(404)
        base = "/wp-content/plugins/%s/" % PRODUCT
        if url.path == base + READMES[PRODUCT][0]:
            return self._send(200, readme(), "text/plain")
        if PRODUCT == "getshop-ecommerce" and url.path == base + "getshopadminpage.php" and VULN:
            if VARIANT == "shorttags":  # PHP prints the file instead of running it
                return self._send(200, '<?\n$tab = "settings";\n?>\n<a href="?page=ge-settings&tab=settings"></a>')
            page = '<a href="?page=ge-settings&tab=settings">Settings</a>\n<div class=\'tabcontent\'>\n'
            if query.get("tab") == ["/../../../../wp-links-opml"]:
                page += '<?xml version="1.0"?>\n<opml version="1.0">\n</opml>\n'
            return self._send(200, page + "</div>")
        if PRODUCT == "locatoraid" and url.path == "/" and query.get("hcs") == ["locatoraid"]:
            return self.locatoraid()
        if PRODUCT == "z-inventory-manager" and url.path == "/" and query.get("pw1") == ["zi3"]:
            return self.plaininventory()
        if PRODUCT == "monetag-official" and url.path == "/wp-admin/admin-post.php":
            if VULN and "update-publisher-zones" in query:
                return self._send(302, headers=[("Location", "http://%s/wp-admin/admin.php?page=monetag"
                                                 % self.headers.get("Host", "localhost"))])
            return self._send(200)
        if url.path == "/":
            ver = READMES[PRODUCT][2 if VULN else 3]
            return self._send(200, '<link href="/wp-content/plugins/%sassets/css/min/frontend.min.css?ver=%s">'
                              % (PRODUCT + "/", ver))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
