#!/usr/bin/env python3
"""A small web site for the crawler-based feeds (http_crawl, #7253).

WEBCRAWL_MODE=vuln: a site with links, a GET form and a POST form (CGI scripts
with parameters) and a password-protected directory.
WEBCRAWL_MODE=patched: one static page with no link, form or CGI.
WEBCRAWL_MODE=coinhive: the vuln site, plus two pages embedding the Coinhive
JavaScript miner (one plain, one with the hex-escaped "split" obfuscation), an
AuthedMine (opt-in) page and a page that only names the services in its text.
WEBCRAWL_MODE=skimmer: the vuln site, plus a checkout page loading a published
card-skimmer script (magentocore.net) and a page that only names skimmer
domains in its text.
WEBCRAWL_MODE=cern: the vuln site, but its 401 /members/ area is served without
authentication when the path is written /./members/ (access rules matched on the
raw URL, as CERN httpd did; http.server itself folds a leading "//" to "/").
WEBCRAWL_MODE=backup: the vuln site, plus backup copies left next to its files:
/search.php.bak (PHP source served as text) and /about.html.old (an older copy
of the page).
WEBCRAWL_MODE=inject: the vuln site, but /cgi-bin/catalog.cgi passes its
parameters to a shell (an echo with $((a+b)) comes back computed) and
/search.php puts q into SQL unescaped (a quote gives a MySQL syntax error).
Nothing is executed: the mock only imitates the replies.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("WEBCRAWL_MODE", "patched")
VULN_MODE = MODE in ("vuln", "coinhive", "skimmer", "cern", "backup", "inject")

HOME = """<html><head><title>Example shop</title>
<link rel="stylesheet" href="/static/site.css"></head><body>
<h1>Example shop</h1>
<a href="/about.html">About</a>
<a href="/cgi-bin/catalog.cgi?category=books&amp;page=1">Books</a>
<a href="/members/">Members</a>
<a href="/logout.php">Log out</a>
<form action="/search.php" method="get"><input name="q" value=""><input type="submit" value="Search"></form>
</body></html>"""

ABOUT = """<html><body><h2>About</h2>
<form action="/contact.php" method="post">
<input name="email"><textarea name="message"></textarea>
<select name="topic"><option value="sales">Sales</option></select>
</form><a href="/">Home</a></body></html>"""

# Coinhive miner pages (WEBCRAWL_MODE=coinhive). The site key is a placeholder.
COINHIVE_BLOG = """<html><head><title>Blog</title>
<script src="https://coinhive.com/lib/coinhive.min.js"></script>
<script>var miner = new CoinHive.Anonymous('NOCTIS-TEST-SITE-KEY'); miner.start();</script>
</head><body><h2>Blog</h2><a href="/news.html">News</a>
<a href="/donate.html">Donate</a> <a href="/privacy.html">Privacy</a></body></html>"""

# AuthedMine asks the visitor first: reported as opt-in required.
COINHIVE_DONATE = """<html><head><title>Donate</title>
<script src="https://authedmine.com/lib/authedmine.min.js"></script>
<script>var miner = new CoinHive.Anonymous('NOCTIS-TEST-SITE-KEY'); miner.start();</script>
</head><body><h2>Donate CPU time</h2></body></html>"""

# Only names the services in text: never reported.
COINHIVE_PRIVACY = """<html><body><h2>Privacy</h2>
<p>We block coin-hive.com, authedmine.com and coinhive.min.js on this site.</p></body></html>"""

COINHIVE_NEWS = r"""<html><head><title>News</title>
<script>var _0x3c=["\x73\x70\x6C\x69\x74","CoinHive"];
var m=new CoinHive.User('NOCTIS-TEST-SITE-KEY','visitor');m.start();</script>
</head><body><h2>News</h2></body></html>"""

# Skimmer pages (WEBCRAWL_MODE=skimmer): the injected tag as published for the
# magentocore.net campaign. Nothing is served from that domain.
SKIMMER_CHECKOUT = """<html><head><title>Checkout</title>
<script type="text/javascript" src="https://magentocore.net/mage/mage.js"></script>
</head><body><h2>Checkout</h2><form action="/checkout.php" method="post">
<input name="cc_number"><input name="cc_cvv"></form>
<a href="/security.html">Security</a></body></html>"""

# Only names skimmer domains in text: never reported.
SKIMMER_SECURITY = """<html><body><h2>Security</h2>
<p>Our CSP blocks magentocore.net, rawgit.net and google-anaiytic.com.</p>
<script src="/static/app.js"></script></body></html>"""

MEMBERS_PAGE = "<html><body><h2>Members area</h2><p>Price list for members.</p></body></html>"

# Backup copies (WEBCRAWL_MODE=backup). The credentials are placeholders.
BACKUP_SEARCH_PHP = """<?php
// search.php: catalogue search
$db = new mysqli('localhost', 'shop', 'NOCTIS-TEST-PASSWORD', 'shop');
$q = $_GET['q'] ?? '';
?>
<html><body>No results</body></html>
"""

# An older copy of /about.html, differing from the live page.
ABOUT_OLD = ABOUT.replace("<h2>About</h2>", "<h2>About (2019 draft)</h2>")

# Imitated shell: the echo of an arithmetic expansion after ; | $( or system('.
SHELL_ECHO = re.compile(r"""(?:;|\||\$\(|system\(')\s*echo\s+(\w*)\$\(\((\d+)\+(\d+)\)\)""")


def inject_reply(path, query):
    """Reply of the inject mode's vulnerable scripts, or None."""
    params = dict(parse_qsl(query, keep_blank_values=True))
    if path == "/cgi-bin/catalog.cgi":
        out = ""
        for v in params.values():
            m = SHELL_ECHO.search(v)
            if m:
                out += m.group(1) + str(int(m.group(2)) + int(m.group(3))) + "\n"
        return "<html><body><pre>" + out + "</pre>No results</body></html>"
    if path == "/search.php" and "'" in params.get("q", ""):
        return ("<html><body><b>Warning</b>: You have an error in your SQL syntax; check the manual "
                "that corresponds to your MySQL server version for the right syntax to use near "
                "'\\'' at line 1</body></html>")
    return None


STATIC_HOME = "<html><head><title>Welcome</title></head><body><h1>It works</h1></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if not VULN_MODE:
            if path == "/":
                self._send(200, STATIC_HOME)
            else:
                self._send(404, "<h1>Not Found</h1>")
            return
        if MODE == "cern" and self.path == "/./members/":
            self._send(200, MEMBERS_PAGE)
            return
        if MODE == "inject":
            reply = inject_reply(path, urlsplit(self.path).query)
            if reply is not None:
                self._send(200, reply)
                return
        if path == "/":
            home = HOME
            if MODE == "coinhive":
                home = home.replace('<a href="/about.html">', '<a href="/blog.html">Blog</a>\n<a href="/about.html">')
            if MODE == "skimmer":
                home = home.replace('<a href="/about.html">', '<a href="/checkout.html">Checkout</a>\n<a href="/about.html">')
            self._send(200, home)
        elif MODE == "coinhive" and path == "/blog.html":
            self._send(200, COINHIVE_BLOG)
        elif MODE == "coinhive" and path == "/news.html":
            self._send(200, COINHIVE_NEWS)
        elif MODE == "coinhive" and path == "/donate.html":
            self._send(200, COINHIVE_DONATE)
        elif MODE == "coinhive" and path == "/privacy.html":
            self._send(200, COINHIVE_PRIVACY)
        elif MODE == "skimmer" and path == "/checkout.html":
            self._send(200, SKIMMER_CHECKOUT)
        elif MODE == "skimmer" and path == "/security.html":
            self._send(200, SKIMMER_SECURITY)
        elif MODE == "backup" and path == "/search.php.bak":
            self._send(200, BACKUP_SEARCH_PHP, ct="application/octet-stream")
        elif MODE == "backup" and path == "/about.html.old":
            self._send(200, ABOUT_OLD)
        elif path == "/about.html":
            self._send(200, ABOUT)
        elif path in ("/cgi-bin/catalog.cgi", "/search.php", "/contact.php"):
            self._send(200, "<html><body>No results</body></html>")
        elif path.startswith("/members/"):
            self._send(401, "<h1>Authorization Required</h1>",
                       extra={"WWW-Authenticate": 'Basic realm="members"'})
        elif path == "/robots.txt":
            self._send(200, "User-agent: *\nDisallow: /private/\n", ct="text/plain")
        elif path == "/private/":
            self._send(403, "<h1>Forbidden</h1>")
        else:
            self._send(404, "<h1>Not Found</h1>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
