#!/usr/bin/env python3
"""OpenBiz Cubi, XATABoost, Nordex and Google Drive for WordPress
(CVE-2018-25209/25300/25333/25326).

MOCK_PRODUCT: cubi | xataboost | nordex | gdrive
LOT697_BUILD: vuln | patched (injected text treated as data, newer readme)
MOCK_VARIANT: "other"   the same paths served by another product
              "reflect" injection points echo what was sent
              "slow"    every login reply is slow, whatever was sent
"""
import os
import re
import time
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "cubi")
VULN = os.environ.get("LOT697_BUILD", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
COLUMNS = 7
CUBI_FORM = '<title>Openbiz Cubi - System Login - Cubi Platform</title><form id="user.form.LoginForm"></form>'
UNION = re.compile(r"-1(?P<q>'?) UNION SELECT (?P<cols>CONCAT\(0x[0-9a-f]+,\d+\*\d+,0x3a\)(?:,CONCAT\(0x[0-9a-f]+,\d+\*\d+,0x3a\))*)#?")
TERM = re.compile(r"CONCAT\(0x([0-9a-f]+),(\d+)\*(\d+),0x3a\)")
NORDEX = re.compile(r"-1' and 6=3 or 1=1\+\(SELECT 1 and ROW\(1,1\)>\(SELECT COUNT\(\*\),CONCAT\(0x([0-9a-f]+),(\d+)\*(\d+),0x3a,FLOOR\(RAND\(0\)\*2\)\)x "
                    r"FROM INFORMATION_SCHEMA\.COLLATIONS GROUP BY x\)a\)\+'")


def computed(match):
    return bytes.fromhex(match[0]).decode() + str(int(match[1]) * int(match[2])) + ":"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.route({})

    def do_POST(self):
        size = int(self.headers.get("Content-Length") or 0)
        self.route(parse_qs(self.rfile.read(size).decode(), keep_blank_values=True))

    def route(self, form):
        url = urlsplit(self.path)
        path = url.path
        if PRODUCT == "gdrive":
            if path == "/wp-content/plugins/wp-google-drive/readme.txt":
                head = "Another Plugin" if VARIANT == "other" else "Google Drive for Wordpress"
                return self.reply(200, "=== %s ===\n\nStable tag: %s\n" % (head, "2.2" if VULN else "2.3"), "text/plain")
        elif PRODUCT == "cubi":
            if path == "/index.php/user/login":
                return self.reply(200, "<title>Sign in</title>" if VARIANT == "other" else CUBI_FORM)
            if path == "/bin/controller.php" and "username" in form:
                name = form["username"][0]
                m = re.fullmatch(r"noctis' AND \(SELECT 1 FROM \(SELECT SLEEP\((\d)\)\)a\) AND '1'='1", name)
                if VARIANT == "slow":
                    time.sleep(4.2)
                elif VULN and m:
                    time.sleep(int(m.group(1)))
                return self.reply(200, CUBI_FORM)
        elif PRODUCT == "xataboost":
            if path == "/news.php":
                brand = "Another CMS" if VARIANT == "other" else "Powered by XATABOOST"
                value = parse_qs(url.query).get("id", [""])[0]
                body = "<h1>News</h1>"
                m = UNION.fullmatch(value)
                if VARIANT == "reflect":
                    body = "<p>No article %s</p>" % escape(value)
                elif VULN and m and not m.group("q"):
                    terms = TERM.findall(m.group("cols"))
                    if len(terms) == COLUMNS:
                        body = "<h1>%s</h1>" % computed(terms[1])
                return self.reply(200, "<html>%s<footer>%s</footer></html>" % (body, brand))
        elif PRODUCT == "nordex":
            if path == "/":
                return self.reply(200, "<title>%s</title>" % ("Router" if VARIANT == "other" else "Nordex Control"))
            if path == "/php/login.php":
                login = form.get("login", [""])[0]
                m = NORDEX.fullmatch(login)
                if VARIANT == "reflect":
                    return self.reply(200, "Duplicate entry: unknown user " + escape(login))
                if VULN and m:
                    return self.reply(200, "<b>Warning</b>: mysqli::query(): (23000/1062): Duplicate entry '%s1' for key 'group_key'"
                                      " in <b>/share/HDA_DATA/Web/php/login.php</b>" % computed(m.groups()))
                return self.reply(200, "FALSE")
        return self.reply(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
