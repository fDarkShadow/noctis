#!/usr/bin/env python3
"""WordPress plugins of lot 6520, one per container (LOT6520_APP), after their real code.

LOT6520_APP: video-list-manager | crm-erp | aweber | app-builder | contentstudio | none
LOT6520_MODE (vuln | patched), LOT6520_VARIANT:
  ""         default
  inactive   the plugin files are on disk but it is not activated
  catchall   every request gets the vulnerable answer, whatever it asks
  oldreadme  aweber: a 0.1 release whose Stable tag still says 5.4
  fixed01    aweber patched: release 0.1.43
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

APP = os.environ.get("LOT6520_APP", "none")
VULN = os.environ.get("LOT6520_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT6520_VARIANT", "")
STATUS_REPLY = '{"status":false,"message":"Your post status is already "}'


def readme(title, tag, heads):
    return "=== %s ===\nStable tag: %s\n\n== Changelog ==\n\n%s" % (
        title, tag, "".join("= %s =\n* Fixes\n\n" % h for h in heads))


def plugin_readme():
    """(path, body) of the installed plugin's readme."""
    if APP == "video-list-manager":
        return "video-list-manager/readme.txt", readme("Video List Manager", "1.7", ["1.0"])
    if APP == "crm-erp":
        return ("crm-erp-business-solution/readme.txt",
                readme("CRM ERP Business Solution | freelancers & SME | for WordPress & WooCommerce", "trunk",
                       ["1.12", "1.11"] if VULN else ["1.14", "1.12"]))
    if APP == "aweber":
        if VARIANT == "fixed01":
            body = readme("Contact Form 7 AWeber Extension", "0.1.43", ["0.1.43", "0.1.40"])
        elif not VULN:
            body = readme("Connect Contact Form 7 and AWeber", "25.11.20.08", ["25.11.20.08", "0.1.40"])
        elif VARIANT == "oldreadme":
            body = readme("Contact Form 7 AWeber Extension", "5.4", ["0.1.38", "0.1.35"])
        else:
            body = readme("Contact Form 7 AWeber Extension", "0.1.40", ["0.1.40", "0.1.35"])
        return "integrate-contact-form-7-and-aweber/readme.txt", body
    if APP == "app-builder":
        tag = "5.5.6" if VULN else "5.5.8"
        return ("app-builder/README.txt",
                readme("App Builder - Create Native Android & iOS Apps On The Flight", tag, [tag + " - 4-Dec-2025"]))
    if APP == "contentstudio":
        tag = "1.3.7" if VULN else "1.4.1"
        return "contentstudio/readme.txt", readme("ContentStudio", tag, [tag])
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        plugin = plugin_readme()
        if plugin and url.path == "/wp-content/plugins/" + plugin[0]:
            return self._send(200, plugin[1], "text/plain")
        if url.path != "/":
            return self._send(404, "Not found", "text/plain")
        if APP == "contentstudio" and VARIANT != "inactive":
            query = parse_qs(url.query, keep_blank_values=True)
            # Only the request that writes nothing is answered: post 0, empty status.
            handled = ("cstu_change_post_status" in query and query.get("post[id]") == ["0"]
                       and query.get("post[status]") == [""])
            if VARIANT == "catchall" or (VULN and handled):
                return self._send(200, STATUS_REPLY)
        self._send(200, "<html><body>Site</body></html>")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode(),
                        keep_blank_values=True)
        url = urlsplit(self.path)
        if url.path != "/":
            return self._send(404, "Not found", "text/plain")
        # Only the bulk action no case handles (0) is answered: the others change videos.
        handled = (APP == "video-list-manager" and VARIANT != "inactive" and "tntBtnAct" in form
                   and form.get("tntActions") == ["0"])
        if VARIANT == "catchall" or handled:
            location = "%s%sm=1" % (self.path, "&" if url.query else "?")
            return self._send(200, "<html><body>Site</body></html>", headers=[("Location", location)])
        self._send(200, "<html><body>Site</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
