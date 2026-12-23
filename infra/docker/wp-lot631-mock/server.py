#!/usr/bin/env python3
"""Mock of the Popup Builder (PopupKit) WordPress plugin and of the PrestaShop advancedpopupcreator module.

MOCK_PRODUCT is popupkit or prestashop. MOCK_MODE is vuln, patched, blocked (vulnerable version,
connection dropped on the injection), other (another product), catchall, frame (the REST nonce is
only in the popup frame), nononce (no nonce published) or spike (patched, one slow reply to the first
delaying request). MOCK_PREFIX is the install directory.
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote_plus, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "popupkit")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")
NONCE = "0123456789"
TITLE = os.environ.get("MOCK_TITLE", "Popup builder with Gamification, Multi-Step Popups")
SPIKED = []


def spike(text):
    """A patched target that happens to be slow once."""
    if MODE == "spike" and sleep_of(text) and not SPIKED:
        SPIKED.append(True)
        time.sleep(5)


def sleep_of(text):
    found = re.search(r"SLEEP\((\d)\)", text)
    return int(found.group(1)) if found else 0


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

    def _path(self):
        path = urlsplit(self.path).path
        return path[len(PREFIX):] if path.startswith(PREFIX + "/") else None

    def _drop(self, text):
        if MODE != "blocked" or "SLEEP(" not in text:
            return False
        self.close_connection = True
        return True

    def _catchall(self):
        if MODE != "catchall":
            return False
        self._send(200, '<html>{"status":"error"} createNonceMiddleware( "%s" )</html>' % NONCE)
        return True

    def _front(self):
        nonce = 'wp.apiFetch.createNonceMiddleware( "%s" );' % NONCE
        if MODE == "frame":
            host = self.headers.get("Host", "localhost")
            return ('<html><iframe class="popupkit" id="popupkit-5" src="http://%s%s/?popupkit-campaigns=p1'
                    '&#038;iframe=true" style="display:none;"></iframe></html>' % (host, PREFIX))
        if MODE == "nononce":
            return "<html>Just another WordPress site</html>"
        return "<html><script>%s</script></html>" % nonce

    def do_GET(self):
        if self._catchall():
            return
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        path = self._path()
        if PRODUCT == "prestashop":
            version = "1.2.7" if MODE in ("patched", "spike") else "1.2.6"
            name = "blockreassurance" if MODE == "other" else "advancedpopupcreator"
            if path == "/modules/advancedpopupcreator/config.xml":
                self._send(200, '<?xml version="1.0" encoding="UTF-8" ?>\n<module>\n<name>%s</name>\n'
                           '<version><![CDATA[%s]]></version>\n</module>\n' % (name, version), "text/xml")
            else:
                self._send(404, "Not found")
        elif path == "/wp-content/plugins/popup-builder-block/readme.txt":
            title = "Hello Dolly" if MODE == "other" else TITLE
            stable = "2.2.3" if MODE in ("patched", "spike") else "2.2.0"
            self._send(200, "=== %s ===\nContributors: x\nStable tag: %s\n" % (title, stable), "text/plain")
        elif path == "/" and query.get("rest_route") == ["/pbb/v1/subscribers"] and MODE != "other":
            if self._drop(unquote_plus(url.query)):
                return
            if MODE == "spike":
                spike(unquote_plus(url.query))
                self._send(200, '{"status":"error","message":"No data found"}', "application/json")
                return
            if MODE == "patched" or self.headers.get("X-WP-Nonce") != NONCE:
                self._send(401, '{"code":"rest_forbidden"}', "application/json")
                return
            time.sleep(sleep_of(unquote_plus(query.get("order_by", [""])[0])))
            self._send(200, '{"status":"error","message":"No data found"}', "application/json")
        elif path == "/" and query.get("iframe") == ["true"]:
            self._send(200, '<script>wp.apiFetch.createNonceMiddleware( "%s" );</script>' % NONCE)
        elif path == "/" and "rest_route" not in query:
            self._send(200, self._front())
        else:
            self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if self._catchall():
            return
        url = urlsplit(self.path)
        if (PRODUCT != "prestashop" or MODE == "other" or self._path() != "/index.php"
                or parse_qs(url.query).get("module") != ["advancedpopupcreator"]):
            self._send(404, "Not found")
            return
        if self._drop(unquote_plus(body)):
            return
        spike(unquote_plus(body))
        if MODE == "vuln":
            time.sleep(sleep_of(parse_qs(body).get("fromController", [""])[0]))
        self._send(200, '{"popups":""}', "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
