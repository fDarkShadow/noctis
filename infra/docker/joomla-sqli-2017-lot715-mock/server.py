#!/usr/bin/env python3
"""Joomla extensions of CVE-2017-20265..20269: one product per container (LOT715_PRODUCT)."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PRODUCTS = {'flipwall': {'comp': 'com_flipwall', 'name': 'Flip Wall', 'vendor': 'Pulse Extensions', 'site': 'pulseextensions.com', 'ver': '8.0', 'new': '8.1', 'man': 'flipwall', 'ctx': 'int', 'param': 'wallid', 'paths': ['index.php?option=com_flipwall&task=click&wallid=']}, 'spmoviedb': {'comp': 'com_spmoviedb', 'name': 'SP Movie Database', 'vendor': 'JoomShaper', 'site': 'joomshaper.com', 'ver': '1.3', 'new': '1.4', 'man': 'spmoviedb', 'ctx': 'str', 'param': 'searchword', 'paths': ['index.php?option=com_spmoviedb&view=searchresults&type=movies&searchword=']}, 'calplanner': {'comp': 'com_calendarplanner', 'name': 'Calendar Planner', 'vendor': 'JoomlaThat', 'site': 'joomlathat.com', 'ver': '1.0.1', 'new': '1.0.2', 'man': 'calendarplanner', 'ctx': 'int', 'param': 'category_id', 'paths': ['index.php/component/calendarplanner/events?searchword=&option=com_calendarplanner&view=events&category_id=', 'index.php?option=com_calendarplanner&view=events&category_id=']}, 'zapcal': {'comp': 'com_zcalendar', 'name': 'Zap Calendar Lite', 'vendor': 'ZContent', 'site': 'zcontent.net', 'ver': '4.3.4', 'new': '4.3.5', 'man': 'zcalendar', 'ctx': 'int', 'param': 'eid', 'paths': ['index.php?option=com_zcalendar&view=plugin&name=rsvp&task=rsvpform&format=raw&user=&eid=']}, 'kissgallery': {'comp': 'com_kissgallery', 'name': 'KissGallery', 'vendor': 'TW Carter', 'site': 'terrywcarter.com', 'ver': '1.0.0', 'new': '1.0.1', 'man': 'kissgallery', 'ctx': 'path', 'param': 'path', 'paths': ['index.php/kissgallery/', 'kissgallery/']}}
P = PRODUCTS[os.environ.get("LOT715_PRODUCT", "flipwall")]
MODE = os.environ.get("LOT715_MODE") or os.environ.get("LOT715_BUILD", "patched")

# The injected value must have the shape that fits the query of that product, so the mock proves the test builds it.
E = r"extractvalue\(1,concat\(0x7e,(\d+)\*(\d+),0x7e\)\)"
SHAPES = {
    "int": r"^-1 AND " + E + r"$",
    "str": r"^zq' AND " + E + r" AND 'a'='a$",
    "path": r"^1 AND " + E + r"$",
}
ROUTES = {
    "flipwall": {"option": "com_flipwall", "task": "click"},
    "spmoviedb": {"option": "com_spmoviedb", "view": "searchresults"},
    "calplanner": {"option": "com_calendarplanner", "view": "events"},
    "zapcal": {"option": "com_zcalendar", "view": "plugin", "name": "rsvp", "task": "rsvpform"},
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _injected(self):
        url = urlsplit(self.path)
        if P["ctx"] == "path":
            m = re.match(r"^/(?:index\.php/)?kissgallery/([^/]+)$", url.path)
            return unquote(m.group(1)) if m else None
        q = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        key = os.environ.get("LOT715_PRODUCT", "flipwall")
        if url.path not in ["/" + p.split("?")[0] for p in P["paths"]]:
            return None
        if any(q.get(k) != v for k, v in ROUTES[key].items()):
            return None
        return q.get(P["param"])

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/administrator/components/%s/%s.xml" % (P["comp"], P["man"]):
            if MODE == "echo":
                return self._send(200, "<html>" + unquote(self.path) + "</html>")
            name, vendor = P["comp"], P["vendor"] + " " + P["site"]
            if MODE == "other":
                name, vendor = "com_weblinks", "Joomla! Project"
            version = P["new"] if MODE == "patched" else P["ver"]
            return self._send(200, '<?xml version="1.0" encoding="utf-8"?>\n<extension type="component">\n'
                              "  <name>%s</name>\n  <author>%s</author>\n  <version>%s</version>\n</extension>\n"
                              % (name, vendor, version), "application/xml")
        value = self._injected()
        if value is None:
            if MODE == "echo":
                return self._send(200, "<html>" + unquote(self.path) + "</html>")
            return self._send(404, "<html>404 - Page not found</html>")
        if MODE == "echo":
            return self._send(200, "<html>XPATH syntax error: no result for " + unquote(self.path) + "</html>")
        m = re.match(SHAPES[P["ctx"]], value)
        if MODE == "vuln" and m:
            return self._send(500, "<html><title>Error: 500</title><p>XPATH syntax error: &#039;~%d~&#039;</p></html>"
                              % (int(m.group(1)) * int(m.group(2))))
        return self._send(200, "<html>" + P["name"] + "</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
