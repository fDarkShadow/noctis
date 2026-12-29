#!/usr/bin/env python3
"""Mock for CVE-2025-1175 (Kelio Visio), CVE-2025-11885 (EchBay Admin Security) and CVE-2025-12017 (VNPAY).

LOT6351_MODE  "vuln" echoes the posted value raw, "patched" escapes it, "other" is another product with the
              same paths, "catchall" echoes every request body and query raw with no product page,
              "errorpage" (Kelio) echoes the username on an error page without the form,
              "nopage" (VNPAY) has the plugin but no page with the shortcode,
              "shortcode" (VNPAY) puts it on a page only the REST search knows, "subdir" serves under /wordpress
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT6351_MODE", "patched")
ECHBAY_FORM = ('<html><head><title>Login security</title></head><body><h2>Login security</h2>'
               '<form action="" method="post"><input type="text" name="_ebnonce" value="%s" /></form></body></html>')
KELIO_FORM = ('<html><head><title>Kelio Visio</title></head><body><form action="PageLoginVisio.do" method="post">'
              '<input type="text" name="username" value="%s"><input type="password" name="password"></form></body></html>')
VNPAY_README = "== VNPAY Payment gateway ==\nContributors: tamdt@vnpay\nTags: WooCommerce\n\nPayment module.\n"
VNPAY_PAGE = ('<html><body><div style="margin-left: 100px"><div style="color: red;font-size: 20px">%s</div>'
              '<div >Mã giao dich:&nbsp<b></b></div></div></body></html>')


def value(raw):
    return raw if MODE not in ("patched",) else html.escape(raw)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _path(self):
        url = urlsplit(self.path)
        path = url.path
        if MODE == "subdir":
            if not path.startswith("/wordpress"):
                return None, {}
            path = path[len("/wordpress"):]
        return path, parse_qs(url.query)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")
        path, _ = self._path()
        form = parse_qs(body)
        if MODE == "catchall":
            self._send(200, unquote(body))
        elif MODE == "other":
            self._send(200, "<html><body><form><input name=\"username\"></form></body></html>")
        elif path == "/PageLoginVisio.do" and MODE == "errorpage":
            self._send(403, "Blocked request: " + form.get("username", [""])[0])
        elif path == "/PageLoginVisio.do":
            self._send(200, KELIO_FORM % value(form.get("username", [""])[0]))
        elif path == "/wp-login.php" and "_ebnonce" in form:
            self._send(200, ECHBAY_FORM % value(form["_ebnonce"][0]))
        else:
            self._send(404, "Not found")

    def do_GET(self):
        path, query = self._path()
        message = query.get("message", [""])[0]
        if MODE == "catchall":
            self._send(200, unquote(self.path))
        elif MODE == "other":
            self._send(200, "<html><body><form><input name=\"username\"></form></body></html>")
        elif path == "/PageLoginVisio.do":
            self._send(200, KELIO_FORM % "")
        elif path == "/wp-login.php":
            self._send(200, ECHBAY_FORM % "")
        elif path == "/wp-content/plugins/vnpay-for-woocommerce/readme.txt":
            readme = VNPAY_README + ("\nStable tag: 1.0.1\n" if MODE == "patched" else "")
            self._send(200, readme, "text/plain; charset=utf-8")
        elif path == "/" and query.get("rest_route") == ["/wp/v2/pages"]:
            self._send(200, '[{"id":42}]' if MODE in ("shortcode", "subdir") else "[]", "application/json")
        elif path == "/" and query.get("pagename") == ["payment-success"] and MODE in ("vuln", "patched"):
            self._send(200, VNPAY_PAGE % value(message))
        elif path == "/" and query.get("page_id") == ["42"] and MODE in ("shortcode", "subdir"):
            self._send(200, VNPAY_PAGE % message)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
