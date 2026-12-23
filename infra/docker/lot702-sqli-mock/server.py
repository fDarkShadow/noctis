#!/usr/bin/env python3
"""Mock of five PHP applications with an SQL injection (lot 702), chosen by LOT702_APP=<cve>[:variant].

LOT702_MODE=vuln runs the injected SQL effect (delay or computed value); patched treats it as text.
Variants: nomarker (another product at the same paths), slow (every request slow), degrading (fast once,
then slow), echo (reflects input).
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote_plus, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT702_MODE", "patched") == "vuln"
APP, _, VARIANT = os.environ.get("LOT702_APP", "CVE-2018-25382").partition(":")
SESSION = "PHPSESSID=noctislot702session"


class Handler(BaseHTTPRequestHandler):
    seen = 0

    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def _delay(self, value):
        m = re.search(r"SLEEP\((\d+)\)", value or "", re.I)
        if VARIANT == "slow":
            time.sleep(1.0)
        elif VARIANT == "degrading":
            # fast once, then slow whatever is asked
            Handler.seen += 1
            if Handler.seen > 1:
                time.sleep(6.5)
        elif VULN and m:
            time.sleep(min(int(m.group(1)), 8))

    def _marker(self, value):
        m = re.search(r"UNION SELECT 1,(?:2,)?CONCAT\(0x([0-9a-f]+),CAST\((\d+)\*(\d+) AS CHAR\),0x([0-9a-f]+)\)",
                      value or "")
        if VARIANT == "echo" or not VULN or not m:
            return value or ""
        head, a, b, tail = m.groups()
        return bytes.fromhex(head).decode() + str(int(a) * int(b)) + bytes.fromhex(tail).decode()

    def do_GET(self):
        url = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        path = url.path
        brand = VARIANT != "nomarker"
        if APP == "CVE-2018-25382":
            if path == "/index.php":
                return self._send(200, "<title>Zechat chat</title>" if brand else "<title>Forum</title>")
            if path == "/profile.php":
                self._delay(query.get("uname"))
                return self._send(200, "<div>profile</div>")
        if APP == "CVE-2018-25406":
            if path == "/index.php":
                return self._send(200, "<title>eNdonesia Portal</title>" if brand else "<title>Portal</title>")
            if path == "/mod.php" and query.get("mod") == "galeri":
                self._delay(query.get("cid"))
                return self._send(200, "<div>album</div>")
            if path == "/mod.php":
                return self._send(200, "<div>module</div>")
        if APP == "CVE-2018-25389" and path == "/lap-anggota-kelompok-pdf.php" and brand:
            return self._send(200, "%PDF-1.3 kelompok")
        if APP == "CVE-2018-25385" and path == "/nilai/monitor_nilai.php":
            title = "MONITORING JURI" if brand else "SCOREBOARD"
            return self._send(200, "<a>%s</a><th>%s</th>" % (title, self._marker(query.get("id_partai"))))
        if APP == "CVE-2018-25394":
            if path == "/kados/index.php":
                return self._send(200, "<title>KADOS</title>" if brand else "<title>Board</title>")
            if path == "/kados/boards_buttons/update_release.php":
                if SESSION not in self.headers.get("Cookie", ""):
                    return self._send(200, "<script>window.location.replace('index.php?warning_message=SESSION_END');</script>")
                return self._send(200, '<input name="form_item_release" value="%s" />' % self._marker(query.get("release_id")))
        return self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        path = urlsplit(self.path).path
        if APP == "CVE-2018-25389" and path == "/lap-anggota-kelompok-pdf.php":
            self._delay(unquote_plus(body))
            return self._send(200, "%PDF-1.3 kelompok")
        if APP == "CVE-2018-25394" and path == "/kados/index.php":
            form = {k: v[0] for k, v in parse_qs(body).items()}
            if form.get("connexion") == "on" and form.get("Flogin") == "admin" and form.get("Fpass") == "admin":
                return self._send(302, "", [("Set-Cookie", SESSION + "; path=/"), ("Location", "index.php")])
            return self._send(200, "<title>KADOS</title>")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
