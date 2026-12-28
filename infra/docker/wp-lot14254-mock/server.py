#!/usr/bin/env python3
# Lot 14254 WordPress mock. LOT14254_APP = acfe | findall | tiare | dtlms.
# vuln / patched via LOT14254_MODE. LOT14254_VARIANT: noform, otherplugin, nomember,
# noreadme, libsonly, mixed, echo, nodump (acfe: the render call answers 200 without any dump).
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

VULN = os.environ.get("LOT14254_MODE", "patched") == "vuln"
APP = os.environ.get("LOT14254_APP", "")
VARIANT = os.environ.get("LOT14254_VARIANT", "")
NONCE = "0a1b2c3d4e"
ACF = "/wp-content/plugins/acf-extended/"


def asset(plugin, path, ver):
    return '<link rel="stylesheet" href="/wp-content/plugins/%s/%s?ver=%s">' % (plugin, path, ver)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _style(self, name, version):
        self._send(200, "/*\nTheme Name: %s\nAuthor: Elated Themes\nVersion: %s\n*/\n" % (name, version), "text/css")

    def do_GET(self):
        path = self.path.split("?")[0]
        if VARIANT == "echo":
            self._send(200, "<html>" + self.path + "</html>")
        elif APP == "acfe" and path == ACF + "readme.txt" and VARIANT != "noreadme":
            name = "Advanced Custom Fields" if VARIANT == "otherplugin" else "Advanced Custom Fields: Extended"
            self._send(200, "=== %s ===\nStable tag: %s\n" % (name, "0.9.1.1" if VULN else "0.9.2"), "text/plain")
        elif APP == "acfe" and path == "/":
            own = "" if VARIANT == "otherplugin" else '<link href="/wp-content/plugins/acf-extended/assets/a.css">'
            self._send(200, '<html><body>%s<a href="/contact/">Contact</a></body></html>' % own)
        elif APP == "acfe" and path == "/contact/" and VARIANT != "noform":
            # The nonce sits past the 32 KiB the crawler keeps.
            self._send(200, "<html><head><style>%s</style></head><body><form class=\"acfe-form\"></form><script>"
                       'acf.data = {"ajaxurl":"/wp-admin/admin-ajax.php","nonce":"%s"};</script></body></html>'
                       % ("a{}" * 14000, NONCE))
        elif APP in ("findall", "tiare") and path == "/wp-content/themes/%s/style.css" % APP:
            if APP == "findall":
                self._style("FindAll", "1.4" if VULN else "1.5")
            else:
                self._style("Tiare", "1.4" if VULN else "1.4.3")
        elif APP in ("findall", "tiare") and path == "/":
            names = [] if VARIANT == "nomember" else (["findall-listing", "findall-membership"] if APP == "findall" else ["tiare-membership"])
            self._send(200, "<html><head>%s</head></html>" % "".join(asset(n, "assets/css/a.min.css", "6.7") for n in names))
        elif APP == "dtlms" and path == "/wp-content/plugins/designthemes-lms/readme.txt" and VARIANT not in ("noreadme", "libsonly", "mixed"):
            self._send(200, "=== DesignThemes LMS ===\nStable tag: %s\n" % ("1.0.4" if VULN else "1.0.5"), "text/plain")
        elif APP == "dtlms" and path == "/":
            head = asset("designthemes-lms", "assets/css/swiper.min.css", "1.0.0")
            if VARIANT != "libsonly":
                head += asset("designthemes-lms", "assets/css/frontend.css", "1.0.4" if VULN else "1.0.5")
                head += asset("designthemes-lms", "assets/css/common.css", "6.7")
            if VARIANT == "mixed":
                head = asset("designthemes-lms", "assets/css/frontend.css", "1.0.6") + asset("designthemes-lms", "assets/js/datetimepicker.js", "1.0.0")
            self._send(200, "<html><head>%s</head></html>" % head)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0) or 0)).decode()
        if VARIANT == "echo":
            self._send(200, "<html>" + data + "</html>")
            return
        form = parse_qs(data)
        if (APP == "acfe" and self.path == "/wp-admin/admin-ajax.php"
                and form.get("action") == ["acfe/form/render_form_ajax"] and form.get("nonce") == [NONCE]):
            name = form.get("form[name]", [""])[0]
            if VARIANT == "nodump":
                self._send(200, '<form class="acfe-form"></form>')
                return
            if VULN and form.get("form[render]") == ["var_dump"] and re.fullmatch(r"[0-9a-f-]{1,64}", name):
                self._send(200, '<form class="acfe-form">array(2) {\n  ["ID"]=>\n  int(0)\n  ["name"]=>\n  string(%d) "%s"\n}\n</form>' % (len(name), name))
                return
            self._send(400, "0")
            return
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
