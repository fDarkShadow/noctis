#!/usr/bin/env python3
"""Mock of three WordPress plugins with PHP object injection.

AFR_PRODUCT  appointments | flickr | regmagic
AFR_MODE     vuln | patched
AFR_VARIANT  "" | other (echoes the request, not WordPress) | norest (appointments: no REST API) |
             nobooking (appointments: no booking page) | nokey (flickr: no API key) |
             blocked (regmagic: admin-ajax refused) | subdir (regmagic: WordPress under /blog) |
             cols14 (regmagic: forms table with 14 columns)
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("AFR_PRODUCT", "appointments")
VULN = os.environ.get("AFR_MODE", "patched") == "vuln"
VARIANT = os.environ.get("AFR_VARIANT", "")

READMES = {
    "appointments": ("appointments", "Appointments ", "2.2.1" if VULN else "2.2.2"),
    "flickr": ("flickr-gallery", "Flickr Gallery", "1.5.2" if VULN else "1.5.3"),
    "regmagic": (
        "custom-registration-form-builder-with-submission-manager",
        "RegistrationMagic-Custom Registration Forms",
        "3.7.9.2" if VULN else "3.7.9.3",
    ),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _visitor_name(self):
        m = re.search(r"wpmudev_appointments_userdata=([^;]+)", self.headers.get("Cookie", ""))
        if not (VULN and m):
            return ""
        d = re.match(r'a:1:\{s:1:"n";s:\d+:"([A-Za-z0-9]*)";\}$', unquote(m.group(1)))
        return d.group(1) if d else ""

    def _booking_form(self):
        return (
            '<div class="appointments-confirmation-wrapper"><input type="text" '
            'class="appointments-name-field-entry" id="appointments-field-customer_name" value="%s" /></div>'
            % self._visitor_name()
        )

    def _route(self, form):
        u = urlsplit(self.path)
        path = u.path
        if VARIANT == "other":
            return self._send(200, "<pre>%s\n%s\n%s</pre>" % (self.path, self.headers.get("Cookie", ""), form))
        if VARIANT == "subdir":
            if not path.startswith("/blog/"):
                return self._send(404, "Not found")
            path = path[len("/blog"):]
        slug, title, version = READMES[PRODUCT]
        if path == "/wp-content/plugins/%s/readme.txt" % slug:
            return self._send(200, "=== %s ===\nStable tag: %s\n\n== Changelog ==\n" % (title, version), "text/plain")
        if PRODUCT == "appointments":
            booking = VARIANT != "nobooking"
            if path == "/" and "rest_route=/wp/v2/pages" in unquote(u.query):
                if VARIANT == "norest":
                    return self._send(404, '{"code":"rest_no_route"}', "application/json")
                pages = [{"link": "/book/", "content": {"rendered": self._booking_form()}}] if booking else []
                return self._send(200, json.dumps(pages).replace("/", "\\/"), "application/json")
            if path == "/":
                return self._send(200, "<html>%s</html>" % (self._booking_form() if booking else "Welcome"))
        if PRODUCT == "flickr" and path == "/" and form.get("action") == "flickr-gallery-page" and VULN:
            m = re.match(
                r'O:15:"phpFlickr_pager":2:\{s:6:"_extra";s:\d+:"noctis_\w+";s:5:"pages";s:\d+:"(\w+)";\}$',
                form.get("pager", ""),
            )
            if VARIANT == "nokey" or not m:
                return self._send(500, "There has been a critical error on this website.")
            body = {"page": form.get("page"), "pages": m.group(1), "html": '<div class="fg-clear"></div>'}
            return self._send(200, json.dumps(body, separators=(",", ":")).replace("/", "\\/"))
        if PRODUCT == "regmagic" and path == "/wp-admin/admin-ajax.php":
            if VARIANT == "blocked":
                return self._send(403, "Forbidden")
            if form.get("action") != "rm_set_otp" or form.get("rm_slug") != "rm_form_sett_manage":
                return self._send(400, "0")
            form_id = form.get("rm_form_id", "")
            name = "Sample Contact Form"
            if VULN and "UNION" in form_id:
                m = re.match(r"-1 UNION SELECT 1,0x([0-9a-f]+)((?:,0)+)$", form_id)
                columns = 14 if VARIANT == "cols14" else 15
                if not m or len(m.group(2)) // 2 != columns - 2:
                    return self._send(200, '<div class="rmagic">You are not authorized to see this page.</div>0')
                name = bytes.fromhex(m.group(1)).decode()
            return self._send(200, '<div class="rmagic">Form <b>%s</b></div>0' % name)
        if path == "/":
            return self._send(200, "<html>Welcome</html>")
        return self._send(404, "Not found")

    def do_GET(self):
        self._route({})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        self._route({k: v[0] for k, v in parse_qs(raw).items()})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
