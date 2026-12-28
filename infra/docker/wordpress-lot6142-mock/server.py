#!/usr/bin/env python3
# Mock of the WordPress plugins of CVE-2025-27345 (Booking Ultra Pro), -27346 (Rebuild Permalinks), -27350
# (Vice Versa), -27352 (Wumii Related Posts) and -27354 (Simple Email Subscriber). MOCK_PRODUCT picks one. Readme
# titles, Stable tags and changelogs are those of the official packages; where no fixed release exists the
# patched readmes are invented next releases. The unsubscribe form is shaped on the official widget run on a real
# WordPress. MOCK_MODE: vuln, patched, other (another product's readme), nowidget (readme only) or reflector
# (every request is echoed raw, no plugin).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "ses")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")
FRONT = os.environ.get("MOCK_FRONT", "widget")  # "static": the widget is only on the search page


def readme(title, tag, *versions):
    log = "".join(f"= {v} =\n* Changes\n\n" for v in versions)
    return f"=== {title}\nStable tag: {tag}\n\n== Changelog ==\n\n{log}"


BUP = "Booking Ultra Pro Appointments Booking Calendar Plugin==="
WUMII = "无觅相关文章插件 ==="
# key: (slug, vuln readme, patched readme)
PRODUCTS = {
    "bup": ("booking-ultra-pro", readme(BUP, "1.1.19", "1.1.19 (04-03-2025)", "1.1.18"),
            readme(BUP, "1.1.20", "1.1.20 (08-03-2025)", "1.1.19")),
    "rp": ("rebuild-permalinks", readme("Rebuild Permalinks ===", "1.6", "1.6"),
           readme("Rebuild Permalinks ===", "1.7", "1.7", "1.6")),
    "vv": ("vice-versa", readme("Vice Versa ===", "2.2.3", "2.2.3"),
           readme("Vice Versa ===", "2.2.4", "2.2.4", "2.2.3")),
    "wu": ("wumii-related-posts", readme(WUMII, "1.0.5.7", "1.0.5.7"), readme(WUMII, "1.0.5.9", "1.0.5.9")),
    "ses": ("simple-email-subscriber", readme("Simple Email Subscriber ===", "4.3", "2.3", "2.2"),
            readme("Simple Email Subscriber ===", "4.3", "2.4", "2.3")),
}
SLUG, VULN, FIXED = PRODUCTS[PRODUCT]
README = f"{PREFIX}/wp-content/plugins/{SLUG}/readme.txt"


def widget(query):
    """Unsubscribe view of the subscription widget: the email parameter lands in the label and two inputs."""
    email = parse_qs(query).get("email", [""])[0]
    if MODE == "patched":
        email = html.escape(email)
    return (f'<form name="unsubscribe_email_form" action=http://blog.example  method="post">'
            f"<label> Thank you for following our service, do you really to unsubscribe our latest blog post "
            f"with the email: {email} ? </label>"
            f'<input hidden="hidden" name="unsubscribe_email" value={email} /></form>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "reflector":
            return self._send(200, f"<html><body>{unquote(self.path)}</body></html>")
        if url.path == README:
            if MODE == "other":
                return self._send(200, readme("Some Other Product ===", "0.1", "0.1"), "text/plain")
            text = VULN if MODE in ("vuln", "nowidget") else FIXED
            return self._send(200, text, "text/plain; charset=utf-8")
        if url.path == f"{PREFIX}/":
            query = parse_qs(url.query)
            shown = PRODUCT == "ses" and MODE in ("vuln", "patched") and (FRONT == "widget" or "s" in query)
            body = widget(url.query) if shown and "unsubscribe" in query else "Home"
            return self._send(200, f"<html><body>{body}</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
