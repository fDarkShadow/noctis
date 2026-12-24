#!/usr/bin/env python3
"""WordPress mock for CVE-2025-26909, 69405, 68018, 22290 and 22523.

LOT2232_MODE: vuln | patched | noproof (affected versions, probes unanswered) |
refused (affected Order Listener, REST API still protected) | other (other products).
LOT2232_BASE: directory WordPress lives in ("" or "/wordpress"); nothing answers outside it.
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("LOT2232_MODE", "patched")
OLD = MODE in ("vuln", "noproof", "refused")
BASE = os.environ.get("LOT2232_BASE", "")
PLUGINS = "/wp-content/plugins/"
THEME = "/wp-content/themes/lorem-ipsum-books-media-store/style.css"


def readme(title, version, contributors="someone"):
    return f"=== {title} ===\nContributors: {contributors}\nStable tag: {version}\n\n== Description ==\n"


def pages():
    if MODE == "other":
        return {
            PLUGINS + "hide-my-wp/readme.txt": readme("Another Plugin", "1.0"),
            PLUGINS + "woc-order-alert/readme.txt": readme("Another Plugin", "1.0"),
            PLUGINS + "ltl-freight-quotes-freightquote-edition/readme.txt": readme("LTL Freight Quotes - Other Edition", "2.0.0"),
            PLUGINS + "schedule/readme.txt": readme("Schedule", "1.0", "another-author"),
            THEME: "/*\nTheme Name: Lorem Ipsum Books\nAuthor: someone else\nVersion: 1.0\n*/\n",
        }
    return {
        PLUGINS + "hide-my-wp/readme.txt": "\ufeff" + readme("WP Ghost (Hide My WP Ghost) - Security & Firewall", "5.4.01" if OLD else "5.4.02"),
        PLUGINS + "woc-order-alert/readme.txt": readme("Order Notification for WooCommerce \u2013 Get Audio Alert on new Orders", "3.6.1" if OLD else "3.6.2"),
        PLUGINS + "ltl-freight-quotes-freightquote-edition/readme.txt": readme("LTL Freight Quotes - FreightQuote Edition", "2.3.11" if OLD else "2.3.12"),
        PLUGINS + "schedule/readme.txt": readme("Schedule", "1.0" if OLD else "1.0.1", "scheduler"),
        THEME: "/*\nTheme Name: Lorem Ipsum | Books & Media Store\nAuthor: ThemeREX\nVersion: %s\n*/\n" % ("1.2.11" if OLD else "1.2.12"),
    }


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if not url.path.startswith(BASE + "/"):
            self._send(404, "Not found")
            return
        url = url._replace(path=url.path[len(BASE):])
        query = parse_qs(url.query)
        if url.path == "/" and query.get("rest_route") == ["/wc/v3/settings"]:
            if MODE == "vuln":
                self._send(200, '[{"id":"wc_admin","sub_groups":[]},{"id":"general","label":"General","sub_groups":[]}]', "application/json")
            else:
                self._send(401, '{"code":"woocommerce_rest_cannot_view","data":{"status":401}}', "application/json")
        elif url.path == PLUGINS + "schedule/read_note.php":
            title = ""
            m = re.search(r"UNION SELECT 1,CONCAT\(CHAR\(78,79,67,84,73,83\),(\d+)\*(\d+)\),29990101,3,4$",
                          unquote(query.get("id", [""])[0]))
            if MODE == "vuln" and m:
                title = "NOCTIS%d" % (int(m[1]) * int(m[2]))
            self._send(200, f'<body><h1>{title}</h1><h2>Schedule time: (29990101)</h2></body>', "text/html")
        elif url.path in pages():
            self._send(200, pages()[url.path])
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        action = form.get("action", [""])[0]
        if self.path != BASE + "/wp-admin/admin-ajax.php" or action != "en_wd_delete_dropship" or MODE in ("patched", "other"):
            self._send(400, "0")
            return
        # only the harmless form of the probe: an id no row can have, and an empty first SELECT
        m = re.fullmatch(r"999999999'\) AND 1=0 UNION SELECT NULL FROM \(SELECT SLEEP\((\d+)\)\)x-- -",
                         form.get("dropship_delete_id", [""])[0])
        if MODE == "vuln" and m:
            time.sleep(min(int(m[1]), 8))
        self._send(200, '"<div class=\\"en_wd_dropship\\"></div>"', "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
