#!/usr/bin/env python3
# Lot 499 WordPress mock. LOT499_APP = eroom | dtx | dk | cleanskin | tonda. vuln / patched via LOT499_MODE.
# LOT499_VARIANT: nomeeting, nopage (version fallback), otherauthor, nomember, echo,
# largehead (the marker sits after 40 KiB of CSS), subdir (WordPress under /blog).
import base64
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("LOT499_MODE", "patched") == "vuln"
APP = os.environ.get("LOT499_APP", "")
VARIANT = os.environ.get("LOT499_VARIANT", "")


def b64(value):
    return base64.urlsafe_b64encode(json.dumps(value, separators=(",", ":")).encode()).decode()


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

    def _style(self, name, author, version):
        self._send(200, "/*\nTheme Name: %s\nAuthor: %s\nVersion: %s\n*/\n" % (name, author, version), "text/css")

    def do_GET(self):
        path = self.path.split("?")[0]
        pad = "<style>%s</style>" % ("a{}" * 14000) if VARIANT == "largehead" else ""
        if VARIANT == "subdir":
            if path == "/":
                self._send(200, '<html><body><link href="/blog/wp-includes/css/a.css"><a href="/blog/stm-zoom/weekly/">Weekly</a></body></html>')
                return
            if not path.startswith("/blog/"):
                self._send(404, "Not found")
                return
            path = path[len("/blog"):]
        if VARIANT == "echo":
            self._send(200, "<html>" + self.path + "</html>")
        elif APP == "eroom" and path == "/wp-content/plugins/eroom-zoom-meetings-webinar/readme.txt":
            self._send(200, "=== eRoom - Webinar & Meeting Plugin ===\nStable tag: %s\n" % ("1.7.1" if VULN else "1.7.2"), "text/plain")
        elif APP == "eroom" and path == "/":
            self._send(200, '<html><body><link href="/wp-content/a.css"><a href="/live/weekly/">Weekly</a></body></html>')
        elif APP == "eroom" and path in ("/live/weekly/", "/stm-zoom/weekly/"):
            self._send(200, '<html><head><link href="%s/wp-content/a.css">%s</head><body class="single single-stm-zoom postid-412">meeting</body></html>'
                       % ("/blog" if VARIANT == "subdir" else "", pad))
        elif APP == "dtx" and path == "/wp-content/plugins/contact-form-7-dynamic-text-extension/readme.txt":
            self._send(200, "=== DTX - Dynamic Text Extension for Contact Form 7 ===\nStable tag: %s\n" % ("5.0.7" if VULN else "5.0.8"), "text/plain")
        elif APP == "dtx" and path == "/":
            self._send(200, '<html><body><a href="/form/">Form</a></body></html>')
        elif APP == "dtx" and path == "/form/" and VARIANT != "nopage":
            host = self.headers.get("Host", "x")
            self._send(200, '<html><head><link href="/wp-content/a.css">%s</head><body><div class="wpcf7"><input class="dtx-pageload"></div><script>var dtx_obj = '
                       '{"ajax_url":"http:\\/\\/%s\\/wp-admin\\/admin-ajax.php","n":"0a1b2c3d4e"};</script></body></html>' % (pad, host))
        elif APP == "dk" and path == "/wp-content/themes/dk/style.css":
            author = "Dhimas Kirana" if VARIANT == "otherauthor" else "ThemeGoods"
            self._style("DK", author, "3.2.1" if VULN else "3.2.2")
        elif APP == "cleanskin" and path == "/wp-content/themes/cleanskin/style.css":
            self._style("CleanSkin", "AncoraThemes", "1.5.0" if VULN else "1.5.1")
        elif APP == "tonda" and path == "/wp-content/themes/tonda/style.css":
            self._style("Tonda", "Select Themes", "1.4" if VULN else "2.6")
        elif APP == "tonda" and path == "/":
            asset = "" if VARIANT == "nomember" else '<script src="/wp-content/plugins/tonda-membership/assets/js/tonda-membership.min.js"></script>'
            self._send(200, "<html><head>%s</head></html>" % asset)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0) or 0)).decode()
        if VARIANT == "subdir":
            if not self.path.startswith("/blog/"):
                self._send(404, "Not found")
                return
            self.path = self.path[len("/blog"):]
        if APP == "eroom" and self.path.endswith("action=stm_zoom_meeting_sign"):
            req = json.loads(data)
            if VARIANT == "nomeeting" or req.get("postId") != 412:
                self._send(400, '{"success":false,"data":{"message":"Invalid meeting."}}', "application/json")
                return
            role = 1 if VULN and req.get("role") == 1 else 0
            token = "%s.%s.c2ln" % (b64({"alg": "HS256", "typ": "JWT"}), b64({"sdkKey": "K", "mn": "1", "role": role, "iat": 1}))
            self._send(200, json.dumps({"success": True, "data": {"signature": token, "password": "mock"}}), "application/json")
        elif APP == "dtx" and self.path == "/wp-admin/admin-ajax.php" and "action=wpcf7dtx" in data:
            if "n=0a1b2c3d4e" not in data:
                self._send(200, "")
                return
            value = "admin@example.com" if VULN else ""
            self._send(200, json.dumps([{"raw_value": "CF7_bloginfo show=admin_email", "value": value}], separators=(",", ":")))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
