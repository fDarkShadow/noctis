#!/usr/bin/env python3
"""Mock for CVE-2010-0956 — OpenCart <= 1.3.2 "page" parameter SQL injection.

Vuln (OpenCart 1.3.2, upload/catalog/controller/product/special.php and search.php,
upload/catalog/model/catalog/product.php, git tag commit 710037f26 "v1.3.2"):
    $page = $this->request->get['page'];                       // htmlentities() only
    $results = $this->model_catalog_product->getProductSpecials($sort, $order,
                                                               ($page - 1) * 12, 12);
    ...
    $sql .= " LIMIT " . (int)$start . "," . (int)$limit;    // no lower bound
and the mysql driver ends the request on a failed query with
    exit('Error: ' . mysql_error() . '<br />Error No: ' . mysql_errno() . '<br />' . $sql);
The list query only runs when the listing is not empty (getTotalProductSpecials() /
getTotalProductsByKeyword()), so product/special needs at least one special offer and
product/search a keyword matching a product name.

Fixed (commit 8f19ea75e, 2009-11-05, shipped in 1.4.0): `if ($start < 0) { $start = 0; }`
before every LIMIT of the product model.

OC_MODE:
  vuln     — the code above: page=-N gives LIMIT -<12*(N+1)>,12 and the MySQL error page.
  patched  — start clamped to 0: the listing is shown.
  reflect  — (TN) patched, but an error banner prints the raw page value with
             "You have an error in your SQL syntax" (no arithmetic done on it).
OC_SPECIALS=0 — store without any special offer (product/special lists nothing and
             never runs the LIMIT query; only product/search can show the flaw).
OC_NAMES=ru — Cyrillic product names (no Latin letter: only a "%" keyword finds them).
OC_DIR (e.g. /shop) serves the store under a sub-directory.
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("OC_MODE", "patched")
BASE = os.environ.get("OC_DIR", "").rstrip("/")
SPECIALS = os.environ.get("OC_SPECIALS", "1") != "0"

PRODUCTS = ["Apple Cinema 30\"", "Canon EOS 5D", "HP LP3065", "iPod Classic",
            "MacBook Pro", "Samsung SyncMaster 941BW", "Sony VAIO"]
if os.environ.get("OC_NAMES") == "ru":
    PRODUCTS = ["Монитор 30\"", "Фотоаппарат", "Плеер", "Ноутбук", "Телевизор", "Клавиатура"]
SPECIAL_IDS = [1, 4] if SPECIALS else []

SQL_HEAD = ("SELECT *, pd.name AS name, p.price, (SELECT ps2.price FROM product_special ps2 "
            "WHERE p.product_id = ps2.product_id AND ps2.customer_group_id = '8' ORDER BY "
            "ps2.priority ASC, ps2.price ASC LIMIT 1) AS special, p.image, m.name AS "
            "manufacturer, ss.name AS stock FROM product p LEFT JOIN product_description pd "
            "ON (p.product_id = pd.product_id) LEFT JOIN product_special ps ON (p.product_id = "
            "ps.product_id) WHERE p.status = '1' AND pd.language_id = '1'")

TOP = ("<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Strict//EN\">\n<html dir=\"ltr\" "
       "lang=\"en\">\n<head>\n<title>{title}</title>\n<base href=\"http://localhost{base}/\" />\n"
       "<link rel=\"stylesheet\" type=\"text/css\" href=\"catalog/view/theme/default/"
       "stylesheet/stylesheet.css\" />\n</head>\n<body>\n<div id=\"container\">\n"
       "<div id=\"header\"><div class=\"div1\"><a href=\"index.php?route=common/home\">"
       "<img src=\"catalog/view/theme/default/image/logo.png\" title=\"Your Store\" /></a>"
       "</div></div>\n")
BOTTOM = ("<div id=\"footer\"><div class=\"div2\">Powered By <a href=\"http://www.opencart.com\">"
          "OpenCart</a><br /> Your Store &copy; 2009</div></div>\n</div>\n</body>\n</html>\n")


def php_num(v):
    """PHP 5 arithmetic on a string: leading numeric prefix, else 0."""
    m = re.match(r"\s*([+-]?\d+)", v)
    return int(m.group(1)) if m else 0


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _page(self, title, inner):
        self._send(200, TOP.format(title=title, base=BASE) + inner + BOTTOM)

    def _listing(self, title, rows, start, q):
        if start < 0:
            if MODE == "vuln":
                sql = "%s%s ORDER BY pd.name ASC LIMIT %d,12" % (SQL_HEAD, q, start)
                self._send(200, "Error: You have an error in your SQL syntax; check the manual "
                           "that corresponds to your MySQL server version for the right syntax "
                           "to use near '%d,12' at line 1<br />Error No: 1064<br />%s"
                           % (start, sql))
                return
            start = 0
        items = "".join("<div class=\"product\"><a href=\"index.php?route=product/product&amp;"
                        "product_id=%d\">%s</a></div>\n" % (i + 1, PRODUCTS[i].replace('"', "&quot;"))
                        for i in rows[start:start + 12])
        self._page(title, "<div id=\"content\"><h1>%s</h1>\n%s</div>\n" % (title, items))

    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        path = u.path
        if BASE:
            if not path.startswith(BASE + "/"):
                return self._send(404, "Not Found", "text/plain")
            path = path[len(BASE):]
        if path not in ("/", "/index.php"):
            return self._send(404, "Not Found", "text/plain")
        qs = urllib.parse.parse_qs(u.query, keep_blank_values=True)
        route = qs.get("route", ["common/home"])[0]
        page_raw = qs.get("page", ["1"])[0]

        if MODE == "reflect" and "page" in qs and php_num(page_raw) < 1:
            return self._page("Error", "<div class=\"warning\">You have an error in your SQL "
                              "syntax: invalid page '%s'</div>\n" % page_raw)

        start = (php_num(page_raw) - 1) * 12
        if route == "product/special":
            if not SPECIAL_IDS:
                return self._page("Special Offers", "<div id=\"content\"><h1>Special Offers</h1>"
                                  "<div class=\"content\">There are no special offer products to "
                                  "list.</div></div>\n")
            return self._listing("Special Offers", [i - 1 for i in SPECIAL_IDS], start,
                                 " AND ps.customer_group_id = '8' GROUP BY p.product_id")
        if route == "product/search":
            kw = qs.get("keyword", [""])[0]
            # MySQL LIKE '%<kw>%': "%" in the keyword is a wildcard (matches everything)
            rx = ".*".join(re.escape(x) for x in kw.lower().split("%"))
            rows = [i for i, n in enumerate(PRODUCTS) if kw and re.search(rx, n.lower())]
            if not rows:
                return self._page("Search", "<div id=\"content\"><h1>Search</h1><div class="
                                  "\"content\">There is no product that matches the search "
                                  "criteria.</div></div>\n")
            return self._listing("Search", rows, start,
                                 " AND pd.name LIKE '%%%s%%'" % kw.replace("'", "\\'"))
        return self._page("Your Store", "<div id=\"content\"><h1>Welcome to Your Store</h1>"
                          "</div>\n")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
