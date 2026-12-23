#!/usr/bin/env python3
"""Five applications with an SQL injection (CVE-2019-25662/25668/25676/25680/25688).

L683_APP:  news | askexpert | giftshop | kados | resourcespace
L683_MODE: vuln | patched (input treated as data) | echo (every request reflected, nothing executed)
L683_VARIANT: giftshop "quoted"; askexpert "xss" (only the reflection), "quoted" (only the quoted form);
              resourcespace "saved" (the account has a watched search), "login" (no anonymous access)
"""
import html
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

APP = os.environ.get("L683_APP", "news")
MODE = os.environ.get("L683_MODE") or os.environ.get("L683_BUILD", "patched")
VARIANT = os.environ.get("L683_VARIANT", "")
VULN = MODE == "vuln"

XPATH = "<p>Database error: XPATH syntax error: '~noctis_48181'</p>"
EXTRACT = "extractvalue(1,concat(0x7e,0x6e6f637469735f,(SELECT 7*6883)))"
KADOS = '<title>KADOS</title><div class="credits">R10-GreenBee - KADOS by Marmotte Technologies</div>'
WATCHED = "/plugins/rse_search_notifications/pages/watched_searches.php"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, body, headers=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        path = unquote(url.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        if MODE == "echo":
            return self.reply(200, "<p>%s</p>" % html.escape(unquote(self.path)))

        if APP == "news" and path.startswith("/index.php/show/news/"):
            hit = path == "/index.php/show/news/1 and " + EXTRACT
            return self.reply(200, XPATH if VULN and hit else "<h1>News</h1>")

        if APP == "askexpert":
            if path == "/list-details.php":
                wanted = "1' and %s#" % EXTRACT if VARIANT == "quoted" else "1 and " + EXTRACT
                hit = VULN and VARIANT != "xss" and q.get("view") == wanted
                return self.reply(200, XPATH if hit else "<h1>Question</h1>")
            if path == "/categorysearch.php":
                value = q.get("cateid", "")
                if not (VULN and VARIANT in ("", "xss")):
                    value = html.escape(value)
                return self.reply(200, "<h1>Category %s</h1>" % value)

        if APP == "giftshop" and path == "/":
            wanted = "1' and %s#" % EXTRACT if VARIANT == "quoted" else "1 and " + EXTRACT
            hit = q.get("s") == wanted and q.get("search_posttype") == "product"
            return self.reply(200, XPATH if VULN and hit else "<h1>Advance Gift Shop</h1>")

        if APP == "kados":
            if path == "/index.php":
                return self.reply(200, KADOS)
            if path == "/projects.php":
                m = re.fullmatch(r"noctis' AND 0 UNION SELECT SLEEP\((\d)\) -- ", q.get("menu_lev1", ""))
                if VULN and m:
                    time.sleep(int(m.group(1)))
                return self.reply(302, "", {"Location": "/index.php"})

        if APP == "resourcespace" and path == WATCHED:
            if VARIANT == "login":
                return self.reply(200, 'ResourceSpace <script>top.location.href="/login.php";</script>')
            page = '<title>ResourceSpace</title><script>pagename="watched_searches";</script>'
            ref = q.get("ref")
            if VULN and q.get("callback") == "checknow" and ref and not ref.isdigit():
                return self.reply(200, "Sorry, an error has occurred. (database) line N/A: Unknown column '%s' in 'where clause'"
                                  "<br/><br/>SELECT * FROM search_saved WHERE enabled=1 AND owner=1 AND ref=%s" % (ref, ref))
            if VARIANT == "saved":
                return self.reply(200, page + '<a href="?offset=0&callback=delete&ref=3">delete</a>')
            return self.reply(200, page + "No watched searches found")

        return self.reply(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
