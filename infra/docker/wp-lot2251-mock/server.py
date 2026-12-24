#!/usr/bin/env python3
# WordPress sites carrying one of the plugins of CVE-2025-48122/48141/48274/48281/48283.
# MOCK_PRODUCT selects the plugin. MOCK_MODE: vuln, patched (fixed release), guarded (vulnerable
# version number but the request is not reachable) or other (readme of a different plugin).
# Spreadsheet only: former (release under the former plugin name) and renamed (5.9.3 under the new name).
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "wpjobportal")
MODE = os.environ.get("MOCK_MODE", "patched")
PHP = os.environ.get("MOCK_PHP", "8.2.29")

SLUG, TITLE, BAD, FIXED = {
    "spreadsheet": ("excel-like-price-change-for-woocommerce-and-wp-e-commerce-light",
                    "=== Spreadsheet Price Changer for WooCommerce and WP E-commerce - Light ===", "2.4.37", "2.4.38"),
    "multicrypto": ("multi-crypto-currency-payment", "== Multi CryptoCurrency Payments ==", "2.0.7", "3.2.1"),
    "wpjobportal": ("wp-job-portal", "=== WP Job Portal - A Complete Recruitment System ===", "2.3.2", "2.3.3"),
    "mystyle": ("mystyle-custom-product-designer", "=== MyStyle Custom Product Designer ===", "3.21.1", "3.21.2"),
    "majestic": ("majestic-support", "=== Majestic Support - Help Desk Plugin ===", "1.1.0", "1.1.1"),
}[PRODUCT]
VERSION = FIXED if MODE == "patched" else BAD
if MODE == "other":
    TITLE = "=== Some Other Plugin ==="


def readme():
    if PRODUCT == "spreadsheet" and MODE in ("former", "renamed"):
        title = "Excel-Like Price Changer for WooCommerce and WP E-commerce - Light" if MODE == "former" else TITLE.strip("= ")
        version = "4.9.8" if MODE == "former" else "5.9.3"
        return f"=== {title} ===\nContributors: x\nStable tag: {version}\n\n== Changelog ==\n"
    stable = "" if PRODUCT == "multicrypto" else f"Stable tag: {VERSION}\n"
    head = f"= Version {VERSION} | 11/09/2025 =" if PRODUCT == "multicrypto" else f"= {VERSION} ="
    return f"{TITLE}\nContributors: x\n{stable}\n== Changelog ==\n\n{head}\n* Update.\n"


def pause(text):
    m = re.search(r"SLEEP\((\d+)\)", text)
    if m:
        time.sleep(min(int(m.group(1)), 10))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        if PHP:
            self.send_header("X-Powered-By", "PHP/" + PHP)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        page = query.get("pagename", [""])[0]
        if url.path == f"/wp-content/plugins/{SLUG}/readme.txt":
            return self._send(200, readme(), "text/plain")
        if PRODUCT == "wpjobportal" and page == "wp-job-portal-jobseeker-controlpanel" \
                and query.get("wpjobportallt") == ["admin_formcategory"]:
            return self._send(200, "<form action='x?task=savecategory'><input type='hidden' name='_wpnonce' "
                                   "id='_wpnonce' value='0123456789' /></form>")
        if PRODUCT == "majestic" and page == "majestic-support-controlpanel" \
                and query.get("mjslay") == ["admin_adduserfeild"]:
            return self._send(200, '<form action="/wp-admin/admin.php?page=x&#038;task=saveuserfeild'
                                   '&#038;formid=1&#038;_wpnonce=abcdef0123"></form>')
        if PRODUCT == "mystyle" and page == "designs":
            orderby = query.get("orderby", [""])[0]
            designs = int(os.environ.get("MOCK_DESIGNS", "2"))
            ids = [102, 101][:designs]
            if MODE == "vuln" and orderby:
                pause(orderby)
                cond = re.match(r"IF\((\d)=(\d),ms_design_id,-ms_design_id\)$", orderby)
                if cond:
                    ids = sorted(ids, reverse=cond.group(1) != cond.group(2))
            links = "".join(f'<a href="/designs/{i}/"><img/></a><a href="/designs/{i}/">{i}</a>' for i in ids)
            return self._send(200, f'<nav><a href="/designs/55">Featured</a></nav>'
                                   f'<div class="mystyle-design-profile-index-wrapper">{links}</div>')
        self._send(404, "Not found")

    def do_POST(self):
        url = urlsplit(self.path)
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        form = {k: v[0] for k, v in parse_qs(raw).items()}
        if PRODUCT == "wpjobportal" and form.get("task") == "savecategory" and form.get("_wpnonce") == "0123456789":
            if MODE == "vuln":
                pause(form.get("parentid", ""))
            return self._send(500, "There has been a critical error on this website.")
        if PRODUCT == "majestic" and form.get("task") == "saveuserfeild" \
                and parse_qs(url.query).get("_wpnonce") == ["abcdef0123"] and form.get("field", "").startswith("noctis_"):
            if MODE == "vuln":
                pause(form.get("id", ""))
            # the plugin ends in wp_redirect() to the configured site address, unreachable from here
            self.send_response(302)
            self.send_header("Location", "http://wordpress.invalid/wp-admin/admin.php?page=majesticsupport_fieldordering")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if PRODUCT == "multicrypto" and parse_qs(url.query).get("wc-api") == ["mccp_check"] \
                and self.headers.get("X-Requested-With") == "XMLHttpRequest":
            m = re.search(r"UNION SELECT .*FROM DUAL WHERE (\d)=(\d)-- -", raw)
            if MODE == "vuln" and m and m.group(1) == m.group(2):
                return self._send(200, "0", "text/plain")
            return self._send(500, '{"code":"internal_server_error"}', "application/json")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
