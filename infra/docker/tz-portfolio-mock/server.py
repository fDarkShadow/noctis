#!/usr/bin/env python3
"""TZ Portfolio / TZ Portfolio+ for Joomla mock (CVE-2026-146801, CVE-2026-146805, CVE-2026-157923, CVE-2026-157948).

GET /index.php?option=com_tz_portfolio[_plus]&view=portfolio&task=portfolio.ajax&shownIds[0]=...
GET /administrator/components/com_tz_portfolio[_plus]/tz_portfolio[_plus].xml

TZ_MODE     vuln     shownIds reaches the query: a false condition empties the article list
            patched  shownIds is cast to integers: both conditions answer alike
            other    neither endpoint exists
            catchall every path returns the article list
The date view (view=date&char=...) behaves the same way; TZ_EMPTY_500 answers 500 for an empty list
(a PHP 8 site running Portfolio+).

TZ_VERSION  release declared by the manifest
TZ_PREFIX   directory Joomla lives under (default "")
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("TZ_MODE", "patched")
VERSION = os.environ.get("TZ_VERSION", "4.1.2")
PREFIX = os.environ.get("TZ_PREFIX", "")
EMPTY_500 = os.environ.get("TZ_EMPTY_500") == "1"
DATE_CONDITION = re.compile(r'^"\) \+ IF\(\((\d+)\*(\d+)=(\d+)\), ASCII\(SUBSTR\(LOWER\(a\.title\),1,1\)\), 0\) \+ ASCII\("$')
CONDITION = re.compile(r"^-1\) AND \((\d+)\*(\d+)=(\d+)$")


def listing(option, empty):
    attr = "data-portfolio-item-id" if option.endswith("_plus") else "data-tp-id"
    articles = "" if empty else '<div class="element" %s="7"><h2>Seo</h2></div>' % attr
    data = {"filter": "", "articles": articles}
    if not option.endswith("_plus"):
        data = {"success": True, "message": None, "data": data}
    return json.dumps(data, separators=(",", ":"))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "catchall" and query.get("view") == ["date"]:
            return self._send(200, '<div itemprop="blogPost">Seo</div>', "text/html")
        if MODE == "catchall":
            return self._send(200, listing(query.get("option", [""])[0], False))
        if MODE == "other":
            return self._send(404, "Not found", "text/plain")
        for com, xml in (("com_tz_portfolio", "tz_portfolio.xml"), ("com_tz_portfolio_plus", "tz_portfolio_plus.xml")):
            if url.path == "%s/administrator/components/%s/%s" % (PREFIX, com, xml):
                return self._send(200, '<?xml version="1.0" encoding="utf-8"?>\n<extension type="component" method="upgrade">\n'
                                  "<name>%s</name>\n<version>%s</version>\n</extension>\n" % (com, VERSION), "application/xml")
        option = query.get("option", [""])[0]
        if url.path == PREFIX + "/index.php" and option.startswith("com_tz_portfolio") and query.get("task") == ["portfolio.ajax"]:
            match = CONDITION.match(query.get("shownIds[0]", [""])[0])
            false = bool(match) and int(match[1]) * int(match[2]) != int(match[3])
            return self._send(200, listing(option, MODE == "vuln" and false))
        if url.path == PREFIX + "/index.php" and option.startswith("com_tz_portfolio") and query.get("view") == ["date"]:
            match = DATE_CONDITION.match(query.get("char", [""])[0])
            true = bool(match) and int(match[1]) * int(match[2]) == int(match[3])
            if MODE == "vuln" and true:
                return self._send(200, '<div class="tp-date-article"><div class="tp-item" itemprop="blogPost">Seo</div></div>', "text/html")
            if EMPTY_500:
                return self._send(500, "0 count(): Argument #1 must be of type Countable|array", "text/html")
            return self._send(200, '<div class="tp-date-article"></div>', "text/html")
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
