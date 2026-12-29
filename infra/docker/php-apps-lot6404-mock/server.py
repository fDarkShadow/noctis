#!/usr/bin/env python3
"""SVX Portal, PHP E-commerce Project and yohanawi Hotel Management reflection pages (lot 6404).

vuln copies the parameter as the products do, patched encodes it, catchall echoes the query on every path inside a
page that carries none of the products' markup, other answers 404. LOT6404_EMPTY_SHOP=1 drops the pagination links.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("LOT6404_MODE", "patched")
EMPTY_SHOP = os.environ.get("LOT6404_EMPTY_SHOP") == "1"


def svx(v):
    return ('<div class=recivers>\n<div id="box_1" class="head">Signal values at <span id="callsign%s">repeater</span>\n'
            '<span id="freq%s"></span><table><tr id="sigtab%s"><td colspan="4">This page requires Javascript and a '
            'modern browser.</td></tr></table></div></div>' % (v, v, v))


def shop(v):
    links = "" if EMPTY_SHOP else ''.join(
        '<li><a href="?start=%d&&status=sub-menu&&id=%s">%d</a></li>' % (i, v, i) for i in (1, 2))
    return ('<!DOCTYPE html><html><head><title>Learn With Fair - Ecommerce</title></head><body>'
            '<div class="page-navigation"><ul>%s</ul></div></body></html>' % links)


def hotel(v):
    return ('<!DOCTYPE html><html><head><title> Hotel Managemnt</title></head><body>'
            '<form class="user" action="modal/room_create.php" method="POST">\n'
            '<div class="alert alert-danger" role="alert">\n\t\t\t                    %s\t\t                    </div>'
            '</form></body></html>' % v)


PAGES = {"/Recivers.php": ("id", svx), "/ecommerce/products.php": ("id", shop),
         "/systemhotel/pages/room.php": ("error", hotel)}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "catchall":
            echo = "".join(v[0] for v in query.values())
            self._send(200, "<html><body><p>You asked for %s</p></body></html>" % echo)
        elif MODE != "other" and url.path in PAGES:
            name, page = PAGES[url.path]
            value = query.get(name, [""])[0]
            self._send(200, page(value if MODE == "vuln" else html.escape(value)))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
