#!/usr/bin/env python3
"""Mock of a WooCommerce shop with the Checkout Files Upload plugin (CVE-2026-103688).

CFU_MODE=vuln accepts any file name on the ajax upload; CFU_MODE=patched refuses file types
WordPress does not allow. CFU_PREFIX serves WordPress under a sub-directory.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

VULN = os.environ.get("CFU_MODE", "patched") == "vuln"
PREFIX = os.environ.get("CFU_PREFIX", "")
# CVE-2026-123122: CFU_PNG=refuse rejects a page disguised as a .png (releases before 2.4.0).
PNG = os.environ.get("CFU_PNG", "accept")
UPLOADED = {}
NONCE = "990ff56fcd"
SESSION = "wp_woocommerce_session_d56e68093707a4c8=t_43bad256ae76%7C%7C1798176133"
PRODUCTS = ('[{"id":7,"name":"Shirt","slug":"shirt","parent":0,"type":"variable"},'
            '{"id":10,"name":"Widget","slug":"widget","parent":0,"type":"simple","variation":""}]')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", cookies=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for c in cookies:
            self.send_header("Set-Cookie", c)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if not self.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = self.path[len(PREFIX):]
        if path.startswith("/?rest_route=/wc/store/v1/products"):
            return self._send(200, PRODUCTS, "application/json")
        if path == "/?add-to-cart=10":
            return self._send(200, "<html>cart</html>", cookies=[
                "woocommerce_items_in_cart=1; path=/", SESSION + "; path=/; HttpOnly"])
        if path == "/checkout/" and SESSION in self.headers.get("Cookie", ""):
            return self._send(200, '<form><input type="hidden" id="wpwham-checkout-files-upload-nonce-1"  '
                              'name="wpwham-checkout-files-upload-nonce-1" value="%s"></form>' % NONCE)
        if path == "/wp-admin/admin-ajax.php?_wpnonce=6732b6c865&wpw_cfu_download_file_uploader=1&wpw_cfu_download_file_key=0":
            cookies = self.headers.get("Cookie", "")
            if "PHPSESSID=" in cookies and UPLOADED:
                return self._send(200, UPLOADED["page"], "text/html;charset=UTF-8" if VULN else "application/octet-stream")
            return self._send(400, "0")
        return self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        if self.path != PREFIX + "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        ct = self.headers.get("Content-Type", "")
        if ct.startswith("application/x-www-form-urlencoded"):
            form = parse_qs(body)
            if form.get("action") == ["alg_ajax_file_delete"] and form.get("nonce") == [NONCE]:
                return self._send(200, '{"result":1,"message":""}')
            return self._send(400, "0")
        name = re.search(r'filename="([^"]+)"', body)
        if "alg_ajax_file_upload" not in body or NONCE not in body or not name:
            return self._send(200, '{"result":0,"message":"The link you followed has expired."}')
        if not VULN and not name.group(1).lower().endswith((".jpg", ".png", ".pdf")):
            return self._send(200, '{"result":0,"message":"Wrong file type: \\".php\\"","error_code":"fail_file_type"}')
        if name.group(1).endswith(".png"):
            if PNG == "refuse":
                return self._send(200, '{"result":0,"message":"Wrong file type","error_code":"fail_file_type"}')
            page = re.search(r"Content-Type: image/png\r\n\r\n(.*?)\r\n--", body, re.S)
            UPLOADED["page"] = page.group(1) if page else ""
            data = ('{"result":1,"data":"<a href=\\"\\/wp-admin\\/admin-ajax.php?_wpnonce=6732b6c865&#038;'
                    'wpw_cfu_download_file_uploader=1&#038;wpw_cfu_download_file_key=0\\" data-file-key=\\"0\\">%s<\\/a>","message":""}'
                    % name.group(1))
            return self._send(200, data, cookies=["PHPSESSID=8bb4238464b3865a157f20e6123a1161; path=/"])
        data = ('{"result":1,"data":"<a href=\\"\\/wp-admin\\/admin-ajax.php?wpw_cfu_download_file_key=0\\" '
                'data-file-key=\\"0\\">%s<\\/a>","message":""}' % name.group(1))
        return self._send(200, data, cookies=["PHPSESSID=8bb4238464b3865a157f20e6123a1161; path=/"])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
