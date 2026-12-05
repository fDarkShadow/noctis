#!/usr/bin/env python3
"""phpMyRecipes 1.2.2 mock — dosearch.php SQL injection (CVE-2014-9347) and
browse.php 'category' SQL injection (CVE-2014-9440).

phpMyRecipes 1.2.2 (last release, never fixed upstream):
  * dosearch.php builds
      SELECT id,name FROM recipes WHERE
        MATCH (name,instructions) AGAINST ('<words…> "<words_exact>" ' IN BOOLEAN MODE)
        AND name LIKE "%<name_exact>%" AND (category=<c1> OR category=<c2>…)
      ORDER BY name
    from raw POST fields and prints every row's name as a result link.
  * browse.php pastes the raw `category` GET value into
      SELECT name   from categories WHERE id=<cat>     (breadcrumb loop,
      SELECT parent from categories WHERE id=<cat>      while $cat != 1)
      SELECT id,name from categories WHERE parent=<category> ORDER BY name
    and a failing sub-category query prints mysql_error() via dberror().
Every page ends with the "phpMyRecipes &copy;2004 Todd Palino" footer.

The SQL engine is emulated: the query is built like the PHP code, quotes and
parentheses must balance, '#' comments the rest out, and only these injected
forms are evaluated:
  UNION ALL SELECT 63,CONCAT(0x<hex>,<a>*<b>,0x<hex>)   (dosearch, 2 columns)
  UNION SELECT CONCAT(0x<hex>,<a>*<b>,0x<hex>)          (browse, 1 column)
  extractvalue(1,concat(0x7e,(SELECT <a>*<b>)))          (XPath error)
The breadcrumb loop compares like PHP 5 (a string is read as its leading
number).

Modes (PMR_MODE):
  vuln         both flaws, MySQL 5.1+, magic_quotes_gpc off.
  magicquotes  both flaws, but POST/GET values are addslashes()-ed, so the
               words_exact quote stays inside the string (categories[] and
               browse.php still inject — numeric context).
  mysql50      both flaws, but the database has no EXTRACTVALUE (MySQL 5.0).
  patched      hardened install: text fields escaped, categories[] and
               category cast to integers.
  reflect      honeypot: phpMyRecipes pages that echo every request value raw
               and print a fake XPath error quoting the raw category, without
               evaluating anything (reflection trap).
PMR_DIR (default "") is the install directory, e.g. "/recipes".
"""
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("PMR_MODE", "patched")
BASE = os.environ.get("PMR_DIR", "").rstrip("/")

# id -> (name, parent)
CATEGORIES = {1: ("Main", None), 2: ("Breakfast", 1), 3: ("Dinner", 1), 4: ("Soups", 3)}
RECIPES = [(7, "Pancakes", 2), (8, "Tomato Soup", 4)]

HEADER = """<html>
<head>
<title>phpMyRecipes - {title}</title>
<LINK HREF="/styles.css" REL="stylesheet" TYPE="text/css">
</head>
<body background="/images/bgrnd76.jpg">
<P CLASS="content-header" ALIGN=LEFT><FONT COLOR="#DCDCDC">{title}</FONT></P>
<TABLE BORDER=2 CELLPADDING=10 WIDTH=90%><TR><TD>
"""
FOOTER = """</TD></TR></TABLE>
<P>
<HR>
<FONT CLASS="footer">phpMyRecipes &copy;2004 Todd Palino<BR>
Don't steal anything, because it's free.</FONT></P>
</body>
</html>
"""


class SqlError(Exception):
    pass


def addslashes(s):
    return s.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"').replace("\0", "\\0")


def leading_int(v):
    """PHP 5 string -> number for a comparison with an int."""
    m = re.match(r"\s*[+-]?\d+", str(v))
    return int(m.group(0)) if m else 0


def strip_sql(sql):
    """Return the query with every quoted string replaced by S and the text
    after an unquoted '#' dropped. Raises SqlError on an open quote."""
    out, quote, i = [], None, 0
    while i < len(sql):
        c = sql[i]
        if quote:
            if c == "\\":
                i += 2
                continue
            if c == quote:
                quote = None
                out.append("S")
        elif c in "'\"":
            quote = c
        elif c == "#":
            break
        else:
            out.append(c)
        i += 1
    if quote:
        raise SqlError("You have an error in your SQL syntax; check the manual that corresponds "
                       "to your MySQL server version for the right syntax to use near '' at line 1")
    text = "".join(out).strip()
    depth = 0
    for c in text:
        depth += {"(": 1, ")": -1}.get(c, 0)
        if depth < 0:
            break
    if depth != 0:
        raise SqlError("You have an error in your SQL syntax; check the manual that corresponds "
                       "to your MySQL server version for the right syntax to use near ')' at line 1")
    return text


def concat(h1, a, b, h2):
    return bytes.fromhex(h1).decode("latin-1") + str(int(a) * int(b)) + bytes.fromhex(h2).decode("latin-1")


CONCAT = r"CONCAT\(0x([0-9a-fA-F]+),(\d+)\*(\d+),0x([0-9a-fA-F]+)\)"
XPATH = r"extractvalue\(1,concat\(0x7e,\(SELECT (\d+)\*(\d+)\)\)\)"


def xpath_error(a, b):
    if MODE == "mysql50":
        raise SqlError("FUNCTION recipes.extractvalue does not exist")
    raise SqlError("XPATH syntax error: '%s'" % ("~" + str(int(a) * int(b)))[:32])


def run_search(where):
    text = strip_sql("SELECT id,name FROM recipes WHERE %s ORDER BY name" % where)
    m = re.search(r"\)\s*UNION ALL SELECT 63," + CONCAT + r"$", text, re.I)
    if m:
        return [(63, concat(*m.groups()))]
    if "UNION" in text.upper():
        raise SqlError("The used SELECT statements have a different number of columns")
    return []


def category_lookup(column, ident):
    """SELECT <column> from categories WHERE id=<ident> -> value or None."""
    text = strip_sql("SELECT %s from categories WHERE id=%s" % (column, ident))
    m = re.fullmatch(r"SELECT \w+ from categories WHERE id=(\d+)", text)
    if m:
        row = CATEGORIES.get(int(m.group(1)))
        if row is None:
            return None
        return row[0] if column == "name" else row[1]
    m = re.fullmatch(r"SELECT \w+ from categories WHERE id=\d+ UNION SELECT " + CONCAT, text, re.I)
    if m:
        return concat(*m.groups())
    m = re.search(XPATH, text, re.I)
    if m:
        xpath_error(*m.groups())
    raise SqlError("You have an error in your SQL syntax")


def sub_categories(category):
    text = strip_sql("SELECT id,name from categories WHERE parent=%s ORDER BY name" % category)
    m = re.fullmatch(r"SELECT id,name from categories WHERE parent=(\d+) ORDER BY name", text)
    if m:
        p = int(m.group(1))
        return [(i, n) for i, (n, par) in CATEGORIES.items() if par == p]
    m = re.search(XPATH, text, re.I)
    if m:
        xpath_error(*m.groups())
    if re.search(r"UNION SELECT " + CONCAT, text, re.I):
        raise SqlError("The used SELECT statements have a different number of columns")
    raise SqlError("You have an error in your SQL syntax")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _page(self, title, content):
        self._send(200, HEADER.format(title=title) + content + FOOTER)

    def _dberror(self, script, reason, err):
        self._page("Database Error",
                   "We seem to have encountered a database error.  Please send email to\n"
                   "<A HREF=\"mailto:bugs@bonkoif.com\">bugs@bonkoif.com</A> with the\n"
                   "following information:<UL>\n<LI>File - %s\n<LI>Reason - %s\n<LI>Text - %s\n</UL><P>\n"
                   % (script, reason, err))

    def _route(self, method):
        split = urlsplit(self.path)
        path = split.path
        if BASE and not path.startswith(BASE + "/"):
            return self._send(404, "<h1>Not Found</h1>")
        page = path[len(BASE):]
        get = parse_qsl(split.query, keep_blank_values=True)
        post = []
        if method == "POST":
            n = int(self.headers.get("Content-Length") or 0)
            post = parse_qsl(self.rfile.read(n).decode("latin-1"), keep_blank_values=True, encoding="latin-1")
        if MODE == "magicquotes":
            get = [(k, addslashes(v)) for k, v in get]
            post = [(k, addslashes(v)) for k, v in post]

        if page in ("/", "/index.php"):
            return self._page("Home", "<P CLASS=\"content\">Welcome to phpMyRecipes.</P>\n")
        if page == "/findrecipe.php":
            return self._page("Search Recipes", "<FORM METHOD=POST ACTION=\"dosearch.php\"></FORM>\n")
        if page == "/dosearch.php":
            return self._dosearch(post)
        if page == "/browse.php":
            return self._browse(dict(get))
        return self._send(404, "<h1>Not Found</h1>")

    def _dosearch(self, post):
        if not post:
            return self._send(302, "", extra={"Location": BASE + "/findrecipe.php"})
        fields = {k: v for k, v in post if not k.endswith("[]")}
        cats = [v for k, v in post if k == "categories[]"]
        if MODE == "reflect":
            return self._page("Search Results", "<P>Results for %s %s</P>\n<P>No recipes found.</P>\n"
                              % (fields.get("words_exact", ""), " ".join(cats)))
        if MODE == "patched":
            fields = {k: addslashes(v) for k, v in fields.items()}
            cats = [str(leading_int(c)) for c in cats]
        words = ""
        if fields.get("words_all"):
            words += "".join("+%s " % w for w in fields["words_all"].split(" "))
        if fields.get("words_exact"):
            words += '"%s" ' % fields["words_exact"]
        if fields.get("words_any"):
            words += fields["words_any"] + " "
        if fields.get("words_without"):
            words += "".join("-%s " % w for w in fields["words_without"].split(" "))
        where = ""
        if words:
            where = "MATCH (name,instructions) AGAINST ('%s' IN BOOLEAN MODE)" % words
        if fields.get("name_exact"):
            like = 'name LIKE "%%%s%%"' % fields["name_exact"]
            where = where + " AND " + like if where else like
        if cats:
            catstr = " OR ".join("category=%s" % c for c in cats)
            where = where + " AND (%s)" % catstr if where else catstr
        if not where:
            return self._page("Search Results", "<P CLASS=\"content\"><FONT SIZE=+1>No recipes found.</FONT></P>\n")
        try:
            rows = run_search(where)
        except SqlError as e:
            return self._dberror("dosearch.php", "Cannot select recipe lines by instructions/name", e)
        if not rows:
            return self._page("Search Results", "<P CLASS=\"content\"><FONT SIZE=+1>No recipes found.</FONT></P>\n")
        body = "<P CLASS=\"content\"><B>Search Results</B></P>\n<TABLE WIDTH=100% BORDER=3>\n"
        for rid, name in rows:
            body += "  <TR>\n    <TD ALIGN=LEFT VALIGN=MIDDLE><A HREF=\"recipes/viewrecipe.php?r_id=%s\">%s</A></TD>\n  </TR>\n" % (rid, name)
        return self._page("Search Results", body + "</TABLE>\n")

    def _browse(self, get):
        category = get.get("category") or "1"
        if MODE == "reflect":
            return self._dberror("browse.php", "Cannot select category list.",
                                 "XPATH syntax error: '~%s' near '%s'" % (category, category))
        if MODE == "patched":
            category = str(leading_int(category))
            if int(category) not in CATEGORIES:
                category = "1"
        crumbs, cat, guard = "", category, 0
        try:
            while leading_int(cat) != 1:
                guard += 1
                if guard > 10:
                    # The real loop spins until max_execution_time.
                    return self._send(500, "<b>Fatal error</b>: Maximum execution time of 30 seconds exceeded")
                name = category_lookup("name", cat) or ""
                crumbs = "<A HREF=\"browse.php?category=%s\">%s</A> &gt; %s" % (cat, name, crumbs)
                parent = category_lookup("parent", cat)
                cat = 0 if parent is None else parent
        except SqlError:
            # name/parent lookups swallow their errors and return ""/0, so
            # the loop never reaches 1 again
            return self._send(500, "<b>Fatal error</b>: Maximum execution time of 30 seconds exceeded")
        content = "<P CLASS=\"content\"><B>Category:</B> <A HREF=\"browse.php?category=1\">Main</A> %s</P>\n<P><HR></P>\n" % crumbs
        try:
            subs = sub_categories(category)
        except SqlError as e:
            # dberror() runs after the breadcrumb was already printed
            return self._send(200, HEADER.format(title="Browse Recipes") + content +
                              "We seem to have encountered a database error.<UL>\n<LI>File - browse.php\n"
                              "<LI>Reason - Cannot select category list.\n<LI>Text - %s\n</UL><P>\n" % e + FOOTER)
        for i, n in subs:
            content += "<TD><A HREF=\"browse.php?category=%s\">%s</A></TD>\n" % (i, n)
        for rid, name, c in RECIPES:
            if str(c) == category:
                content += "<A HREF=\"recipes/viewrecipe.php?r_id=%s\">%s</A>\n" % (rid, name)
        return self._page("Browse Recipes", content)

    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        self._route("POST")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
