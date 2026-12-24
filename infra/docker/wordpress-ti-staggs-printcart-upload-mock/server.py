#!/usr/bin/env python3
"""Lot 2191 mock: WordPress file uploads (CVE-2025-39380, 39401, 47577, 47637, 47641).

WPUP_PRODUCT: ti | staggs | printcart | hospital | wpams
WPUP_MODE: vuln | patched | noexec (PHP served as source) | stale (fixed code, old readme) | other (plugin absent)
No file is written: uploads are kept in memory, and a "PHP" upload only runs the echo of a product.
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
import base64

from mocklib import serve

PRODUCT = os.environ.get("WPUP_PRODUCT", "ti")
MODE = os.environ.get("WPUP_MODE", "patched")
FIXED = MODE in ("patched", "stale")
NONCE = "0a1b2c3d4e"
FILES = {}

README = {
    "ti": ("ti-woocommerce-wishlist/readme.txt", "=== TI WooCommerce Wishlist ===", "2.9.2", "2.10.0"),
    "staggs": ("staggs/README.txt", "=== STAGGS - Product Configurator Toolkit ===", "2.11.0", "2.12.0"),
    "printcart": ("printcart-integration/readme.txt", "=== Printcart Store - Web to Print Product Designer ===", "2.3.8", "2.4.0"),
    "hospital": ("hospital-management/readme.txt", "=== Hospital Management System ===", "47.0", "48.0"),
    "wpams": ("apartment-management/readme.txt", "=== WPAMS - Apartment Management System ===", "44.0", "45.0"),
}


def multipart(body, ctype):
    """name -> (filename or None, bytes)"""
    out = {}
    m = re.search(r"boundary=(\S+)", ctype or "")
    if not m:
        return out
    for part in body.split(b"--" + m.group(1).encode()):
        head, sep, data = part.partition(b"\r\n\r\n")
        name = re.search(rb'name="([^"]*)"', head)
        if not sep or not name:
            continue
        fname = re.search(rb'filename="([^"]*)"', head)
        out[name.group(1).decode()] = (fname.group(1).decode() if fname else None, data[:-2])
    return out


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        path, query = url.path, parse_qs(url.query)
        slug, title, old, new = README[PRODUCT]
        if MODE != "other" and path == "/wp-content/plugins/" + slug:
            version = new if MODE == "patched" else old
            return self._send(200, f"{title}\nStable tag: {version}\n\n== Changelog ==\n", "text/plain")
        if PRODUCT == "staggs" and query.get("rest_route") == ["/wc/store/v1/products"]:
            return self._send(200, '[{"id":11,"name":"Lab Chair","slug":"lab-chair","parent":0},'
                                   '{"id":12,"name":"Lab \\"Desk\\"","slug":"lab-desk","parent":0}]', "application/json")
        if path in FILES:
            data = FILES[path]
            m = re.search(rb"echo 'NCT'\.\((\d+)\*(\d+)\);", data)
            if m and path.endswith(".php") and MODE != "noexec":
                del FILES[path]  # the payload unlinks itself
                return self._send(200, "NCT%d" % (int(m.group(1)) * int(m.group(2))))
            return self._send(200, data, "text/plain")
        return self._send(404, "Not Found")

    def do_POST(self):
        path = urlsplit(self.path).path
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        ctype = self.headers.get("Content-Type", "")
        if MODE == "other":
            return self._send(404, "Not Found")
        if PRODUCT == "ti" and path == "/":
            return self.ti(multipart(body, ctype))
        if path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not Found")
        if PRODUCT == "staggs":
            return self.staggs(parse_qs(body.decode("latin-1")))
        if PRODUCT == "printcart":
            if ctype.startswith("application/x-www-form-urlencoded"):
                if parse_qs(body.decode()).get("action") == ["nbd_check_use_logged_in"]:
                    return self._send(200, '{"is_login":0,"nonce":"%s","nonce_get":"ffffffffff"}' % NONCE, "application/json")
                return self._send(400, "0")
            return self.printcart(multipart(body, ctype))
        return self._send(400, "0")

    def ti(self, form):
        field = lambda n: form.get(n, (None, b""))[1]
        upload = form.get("wccpf_noctis")
        if field("tinv_wishlist_id") and field("product_id") not in (b"", b"0") and field("form[wccpf_noctis]") and upload:
            # 2.10.0 keeps WordPress' file type check, which refuses .php
            if not FIXED and upload[0]:
                FILES["/wp-content/uploads/" + time.strftime("%Y/%m/", time.gmtime()) + upload[0]] = upload[1]
        return self._send(200, '{"msg":"","status":false,"action":"add_to_wishlist"}', "application/json")

    def staggs(self, form):
        one = lambda n: form.get(n, [""])[0]
        if one("action") != "add_product_to_cart":
            return self._send(400, "0")
        value = one("options[0][value]")
        # only product 12 is configurable
        if one("product_id") == "12" and one("options[0][name]") and one("product_price") and "base64" in value:
            name, _, data = value.partition("|")
            if FIXED:
                name = name.replace(".", "-")
            FILES["/wp-content/uploads/staggs/" + name] = base64.b64decode(data.partition(",")[2])
        return self._send(200, '{"fragments":{},"cart_hash":""}', "application/json")

    def printcart(self, form):
        field = lambda n: form.get(n, (None, b""))[1].decode("latin-1")
        upload = form.get("file")
        if field("action") != "nbd_upload_design_file" or field("nonce") != NONCE or not upload or not upload[0]:
            return self._send(200, "Security error")
        if FIXED and upload[0].endswith(".php"):
            return self._send(200, '{"flag":0,"mes":"Error occurred with file upload!","src":""}', "application/json")
        name = "1700000000" + upload[0]
        FILES["/wp-content/uploads/nbdesigner/uploads/%s/%s" % (field("nbu_item_key"), name)] = upload[1]
        return self._send(200, '{"flag":1,"mes":"Upload success !","src":"","name":"%s"}' % name, "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
