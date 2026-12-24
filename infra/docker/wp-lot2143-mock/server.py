#!/usr/bin/env python3
"""Mock of a WordPress site with five plugins (CVE-2025-7665, -7692, -8342, -8420, -9990).

LOT2143_MODE: vuln, patched (fixed releases and fixed handlers), other (a site without these plugins),
readme (vulnerable releases, nothing to probe: no login settings, no form, include errors hidden),
echo (a catch-all that reflects the request),
oldbuilder (the emarket-design release before the "lite" form builder, translated login messages)."""
import hashlib
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT2143_MODE", "patched")
VULN = MODE in ("vuln", "readme", "oldbuilder")
PAGENUM = "emd_form_builder_pagenum" if MODE == "oldbuilder" else "emd_form_builder_lite_pagenum"
LOGIN_NONCE = "1a2b3c4d5e"
FORM_NONCE = "5e4d3c2b1a"


def readme(title, stable, contributors="x"):
    return "=== %s ===\r\nContributors: %s\r\nStable tag: %s\r\n\r\n== Description ==\r\nLab.\r\n" % (title, contributors, stable)


READMES = {
    "miniorange-firebase-sms-otp-verification/readme.txt": readme(
        "Miniorange OTP Verification with Firebase", "3.6.2" if VULN else "3.6.3", "cyberlord92"),
    # the plugin was never fixed: a patched site no longer has it
    "orion-login-with-sms/readme.txt": readme("Orion Login with SMS", "4.9.2", "gsayed786") if VULN else None,
    "login-with-phone-number/readme.txt": readme(
        "WooCommerce OTP Login With Phone Number, OTP Verification", "1.8.47" if VULN else "1.8.48", "glboy"),
    "request-a-quote/readme.txt": readme(
        "Request a Quote", "2.1.0" if MODE == "oldbuilder" else "2.5.2" if VULN else "2.5.3", "emarket-design,safiye"),
    "wp-helpdesk-integration/README.txt": (
        "# WordPress Helpdesk Integration\nContributors: smackcoders, smacksupport\nStable tag: 1.4\n" if VULN else None),
}

PHPINFO = ("<!DOCTYPE html><html><head><title>PHP 8.3.6 - phpinfo()</title></head><body><h1>PHP Version 8.3.6</h1>"
           "</body></html><p>There has been a critical error on this website.</p>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _home(self):
        page = '<html><head><link rel="stylesheet" href="/wp-content/themes/x/style.css"></head><body>'
        page += '<a href="/get-a-quote/">Get a quote</a>'
        if MODE in ("vuln", "patched", "oldbuilder"):
            page += ('<script>var olwsLoginData = {"ajaxUrl":"/wp-admin/admin-ajax.php","ajaxNonce":"%s",'
                     '"pluginSettings":{"countryCode":"91"}};</script>' % LOGIN_NONCE)
        return page + "</body></html>"

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query, keep_blank_values=True)
        if MODE == "echo":
            return self._send(200, "<html><body>%s</body></html>" % self.path)
        if url.path.startswith("/wp-content/plugins/"):
            text = READMES.get(url.path[len("/wp-content/plugins/"):]) if MODE != "other" else None
            return self._send(200, text, "text/plain") if text else self._send(404, "Not found")
        if url.path == "/":
            portal = query.get("portal_type", [None])[0]
            # includes/{portal_type}Functions.php, only freshdeskFunctions.php is on disk here
            if portal and MODE in ("vuln", "readme") and not portal.endswith("includes/freshdesk"):
                if MODE == "vuln":
                    return self._send(500, "<p>There has been a critical error on this website.</p>")
            return self._send(200, self._home())
        if url.path == "/get-a-quote/":
            form = ""
            if MODE in ("vuln", "patched", "oldbuilder"):
                form = ('<script>var emd_form_vars = {"ajax_url":"/wp-admin/admin-ajax.php","file":{"nonce":"0000000000",'
                        '"maxSize":2000},"nonce":"%s"};\n</script>' % FORM_NONCE)
            return self._send(200, "<html><body>%s</body></html>" % form)
        if url.path == "/wp-admin/admin-ajax.php" and query.get("action") == [PAGENUM]:
            if MODE == "other":
                return self._send(400, "0")
            if query.get("nonce") != [FORM_NONCE]:
                return self._send(403, "-1")
            if MODE not in ("vuln", "oldbuilder"):
                return self._send(200, "")
            if query.get("app", [""])[0].lower() == "phpinfo":
                return self._send(500, PHPINFO)
            return self._send(500, "<p>There has been a critical error on this website.</p>")
        return self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode()
        if MODE == "echo":
            return self._send(200, "<html><body>%s %s</body></html>" % (self.path, raw))
        form = {k: v[0] for k, v in parse_qs(raw).items()}
        if MODE == "other" or urlsplit(self.path).path != "/wp-admin/admin-ajax.php" \
                or form.get("action") != "olws_verify_otp" or form.get("security") != LOGIN_NONCE:
            return self._send(400, "0")
        phone, otp, ref = form.get("phone", ""), form.get("otp", ""), form.get("resParam[ref_id]", "")
        local = re.sub("^91", "", phone)
        ok = MODE in ("vuln", "oldbuilder") and ref == hashlib.md5(("91" + local + otp).encode()).hexdigest()
        message = "User not found" if ok else "Verification code is invalid"
        if MODE == "oldbuilder":
            message = "Utilisateur introuvable" if ok else "Code de verification invalide"
        return self._send(200, '{"success":true,"data":{"verified":%s,"loginStatus":false,"errorMessage":"%s"}}'
                          % ("true" if ok else "false", message), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
