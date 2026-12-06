#!/usr/bin/env python3
"""Mock for CVE-2009-4940 — ZeusCart showmaincatlanding maincatid SQL injection.

Vuln (index.php?do=featured&action=showmaincatlanding, no authentication) —
Core_CFeaturedItems::getMaincatlandContent():
    SELECT b.html_content FROM category_table a INNER JOIN html_contents_table b
        ON a.category_content_id = b.html_content_id WHERE a.category_id =".$maincatid
The first row's html_content is printed inside <div id="product_tbbg" ...>. A tiny
evaluator emulates MySQL/MariaDB for a one-column UNION SELECT (0x hex literals,
integers, a*b, CONCAT()); "#" or "-- " (dashes followed by whitespace or the end of the
query) ends it. Any other SQL makes the query fail and the block stays empty.
Patched: maincatid cast with (int) (no fixed release exists; this is what a hardened
install looks like). The UNION never runs.
Reflect (TN): the raw maincatid value is printed in the page, unevaluated.
CVE-2015-2184 (additive): the admin front controller (/admin/?do=getphpinfo) runs
phpinfo() without a login in vuln mode; patched redirects every /admin/ request to the
login form; honeypot mode answers phpinfo() for any /admin/ query (a control request
must expose it).
ZEUSCART_DIR (e.g. /zeuscart) serves the application under a sub-directory.
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ZEUSCART_MODE", "patched")
BASE = os.environ.get("ZEUSCART_DIR", "").rstrip("/")
CONTENT = {"1": "<p>Browse our latest electronics.</p>", "2": "<p>Books and more.</p>"}
TOP = ("<html><head><title>ZeusCart</title>"
       "<link href=\"" + BASE + "/templates/default/css/style.css\" rel=\"stylesheet\" />"
       "</head><body><div id=\"header\"><a href=\"" + BASE + "/index.php?do=indexpage\">"
       "<img src=\"" + BASE + "/images/logo/logo.jpg\" alt=\"ZeusCart\" /></a></div>\n")
BOTTOM = ("<div id=\"footer\">Powered by <a href=\"http://www.zeuscart.com\">ZeusCart</a>"
          "</div></body></html>\n")


PHPINFO = ("<!DOCTYPE html><html><head><title>phpinfo()</title></head><body>"
           "<div class=\"center\"><table><tr class=\"h\"><td><h1 class=\"p\">PHP Version "
           "5.3.29</h1></td></tr></table><h2>Configuration</h2>"
           "<table><tr><td class=\"e\">Loaded Configuration File </td>"
           "<td class=\"v\">/etc/php5/apache2/php.ini </td></tr>"
           "<tr><td class=\"e\">System </td><td class=\"v\">Linux zeus 3.2.0 </td></tr>"
           "</table></div></body></html>\n")


class SqlError(Exception):
    pass


def split_top(s):
    out, depth, cur = [], 0, ""
    for ch in s:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    out.append(cur)
    return [x.strip() for x in out]


def ev(e):
    e = e.strip()
    m = re.fullmatch(r"(?i)concat\((.*)\)", e, re.S)
    if m:
        return "".join(ev(x) for x in split_top(m.group(1)))
    m = re.fullmatch(r"0x([0-9a-fA-F]+)", e)
    if m and len(m.group(1)) % 2 == 0:
        return bytes.fromhex(m.group(1)).decode("latin1")
    m = re.fullmatch(r"(-?\d+)\s*\*\s*(-?\d+)", e)
    if m:
        return str(int(m.group(1)) * int(m.group(2)))
    if re.fullmatch(r"-?\d+", e):
        return e
    raise SqlError("syntax")


def php_int(v):
    m = re.match(r"\s*([+-]?\d+)", v)
    return m.group(1).lstrip("+") if m else "0"


def run_query(value):
    """html_content rows of the landing query with $maincatid pasted at its end."""
    m = re.search(r"#|--(\s|$)", value)
    if m:
        value = value[:m.start()]
    m = re.fullmatch(r"\s*(-?\d+)\s*(?:union\s+(?:all\s+)?select\s+(.*?))?\s*", value,
                     re.I | re.S)
    if not m:
        raise SqlError("syntax")
    rows = [CONTENT[m.group(1)]] if m.group(1) in CONTENT else []
    if m.group(2) is not None:
        cols = split_top(m.group(2))
        if len(cols) != 1:
            raise SqlError("The used SELECT statements have a different number of columns")
        rows.append(ev(cols[0]))
    return rows


def landing(content, crumb=""):
    out = TOP + "<table><tr><td align=\"left\"><a href=\"?do=indexpage\">Home</a> " + crumb
    out += "</td></tr></table>"
    if content:
        out += ("<div id=\"product_tbbg\" style=\"padding:2px;border: 1px solid "
                "rgb(201, 73, 51); margin-top: 14px;\">" + content + "</div>")
    out += ("<div class=\"quickview_border\" style=\"margin-top:14px;\"><div class=\"heading1\">"
            "<span class=\"headingTXT\">Sub Categories</span></div></div>")
    return out + BOTTOM


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path in (BASE + "/admin/", BASE + "/admin"):
            return self._admin(urllib.parse.parse_qs(url.query, keep_blank_values=True))
        if url.path not in (BASE + "/", BASE + "/index.php"):
            return self._send(404, "<h1>Not Found</h1>")
        q = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        if (q.get("do", [""])[0] != "featured"
                or q.get("action", [""])[0] != "showmaincatlanding"):
            return self._send(200, TOP + "<div>Featured products</div>" + BOTTOM)
        value = q.get("maincatid", [""])[0]
        if MODE == "reflect":
            return self._send(200, landing("", "&gt;&gt; " + value))
        if MODE == "patched":
            return self._send(200, landing(CONTENT.get(php_int(value), "")))
        try:
            rows = run_query(value)
        except SqlError:
            rows = []
        return self._send(200, landing(rows[0] if rows else ""))

    def _admin(self, q):
        do = q.get("do", [""])[0]
        if MODE == "honeypot" or (MODE == "vuln" and do == "getphpinfo"):
            return self._send(200, PHPINFO)
        return self._send(200, TOP + "<form action=\"?do=adminlogin\">"
                          "<h2>Admin Login</h2><input name=\"username\"></form>" + BOTTOM)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
