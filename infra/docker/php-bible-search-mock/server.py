#!/usr/bin/env python3
# Mock for PHP Bible Search 0.99 (bible.php) — CVE-2010-2616 (chapter SQL
# injection) and CVE-2010-2617 (chapter reflected cross-site scripting).
#
# Modelled on the real 0.99 bible.php (the only release, SourceForge project
# phpbiblesearch, 2003):
#   * the page title is "PHP Bible Search ::";
#   * the book list is "None Selected" (key 0) followed by the rows of the
#     books table; when a book is selected (book=<key>, key 0 included) the
#     page prints "<book> chapter <chapter>" with chapter unescaped (XSS);
#   * with an empty string and book != "0" it runs
#       SELECT verse, text FROM bible WHERE book='<book>' AND chapter='<chapter>'
#     and prints the text column of every row, or dies with
#     "Can not execute query. MySQL said<mysql_error()>" (SQL injection).
# Only the SQL the feed sends is emulated: a 2-column
#   <x>' UNION SELECT <e>,<e>-- -
# with <e> an integer or CONCAT(0x<hex>,<a>*<b>,0x<hex>). Any other value
# holding a quote is a syntax error.
#
# PBS_MODE
#   vuln       : the flaws above, magic_quotes_gpc off.
#   patched    : a hand-hardened copy (no fixed release exists): chapter and
#                book escaped for SQL and HTML.
#   magicquotes: the vulnerable code with magic_quotes_gpc on (PHP < 5.4
#                default): quotes are backslash-escaped, so the SQL injection
#                is not exploitable, but the quote-free XSS still is.
#   reflector  : not bible.php — a page carrying the same title that prints
#                every parameter unescaped (generic reflector, wrong product).
# PBS_DIR    install folder, default "/phpbiblesearch" ("" = web root).
# PBS_BOOKS  number of rows in the books table, default 66 (0 = empty table).
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("PBS_MODE", "patched")
DIR = os.environ.get("PBS_DIR", "/phpbiblesearch")
NBOOKS = int(os.environ.get("PBS_BOOKS", "66"))

NAMES = ["Genesis", "Exodus", "Leviticus", "Numbers", "Deuteronomy"]
BOOKS = {0: "None Selected"}
for i in range(1, NBOOKS + 1):
    BOOKS[i] = NAMES[i - 1] if i <= len(NAMES) else "Book %d" % i
VERSES = {("1", "1"): ["In the beginning God created the heaven and the earth.",
                       "And the earth was without form, and void."]}

HEAD = ("<head>\n<title>PHP Bible Search ::</title><style type=\"text/css\"></style>\n"
        "</head>\n<body onLoad=\"document.f.string.focus()\">\n")
FOOT = ("</table>\n<table border=\"0\"><tr><td><h7><b><font color=\"#ffffff\">PHP Bible Search</h7>"
        "</b><small> Ver:  0.99</small></td></tr>\n</table>\n</body>\n</html>\n")

EXPR = r"(?:-?\d+|CONCAT\(0x[0-9a-f]+,\d+\*\d+,0x[0-9a-f]+\))"
UNION = re.compile(r"^(.*?)' UNION SELECT (" + EXPR + r"),(" + EXPR + r")-- -$", re.I | re.S)


def sql_value(e):
    m = re.match(r"CONCAT\(0x([0-9a-f]+),(\d+)\*(\d+),0x([0-9a-f]+)\)$", e, re.I)
    if not m:
        return e
    return (bytes.fromhex(m.group(1)).decode("latin-1") + str(int(m.group(2)) * int(m.group(3)))
            + bytes.fromhex(m.group(4)).decode("latin-1"))


def syntax_error(rest):
    return ("You have an error in your SQL syntax; check the manual that corresponds to your "
            "MySQL server version for the right syntax to use near '%s' at line 1" % rest[:80])


def run_query(book, chapter):
    """Returns (rows, error) for SELECT verse, text ... book='<book>' AND chapter='<chapter>'."""
    if "'" in book:
        return None, syntax_error(book.split("'", 1)[1] + "' AND chapter='" + chapter + "'")
    m = UNION.match(chapter)
    if m and "'" not in m.group(1):
        rows = list(VERSES.get((book, m.group(1)), []))
        rows.append(sql_value(m.group(3)))
        return rows, None
    if "'" in chapter:
        return None, syntax_error(chapter.split("'", 1)[1] + "'")
    return list(VERSES.get((book, chapter), [])), None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path not in (DIR + "/bible.php",):
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        q = dict(parse_qsl(url.query, keep_blank_values=True))
        if MODE == "reflector":
            body = HEAD + "".join("<p>%s = %s</p>\n" % (k, v) for k, v in q.items()) + FOOT
            self._send(200, body)
            return
        string = q.get("string", "")
        book = q.get("book", "")
        chapter = q.get("chapter", "")
        if MODE == "magicquotes":
            book = book.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"')
            chapter = chapter.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"')
        if MODE == "patched":
            show_chapter = html.escape(chapter)
            # cast to integers: nothing the client sends reaches the SQL text
            sql_book, sql_chapter = re.sub(r"[^0-9]", "", book), re.sub(r"[^0-9]", "", chapter)
        else:
            show_chapter = chapter
            sql_book, sql_chapter = book, chapter
            if MODE == "magicquotes":
                # \' stays inside the literal: no injection
                sql_book = sql_book.replace("\\'", "")
                sql_chapter = sql_chapter.replace("\\'", "")

        out = [HEAD, "<table><tr><td><h1><font color=\"#ffffff\">PHP Bible Search</h1>\n",
               "<form name=f action='bible.php' method='get'>\n",
               "<INPUT CLASS=\"small\" TYPE=\"text\" NAME=\"string\" SIZE=\"50\" VALUE=\"%s\">\n"
               % (html.escape(string) if MODE == "patched" else string),
               "<SELECT NAME=\"book\" CLASS=\"small\">\n"]
        for k, v in BOOKS.items():
            out.append("<OPTION VALUE=\"%d\"%s>%s\n" % (k, " selected" if book != "" and str(k) == book else "", v))
        out.append("</SELECT>\n</form>\n</td></tr>\n")
        if book != "":
            for k, v in BOOKS.items():
                if str(k) == book:
                    if chapter == "0":
                        out.append("<tr><td><b><font color=\"#ffffff\"> chapter currently not selected</b></td></tr>\n")
                    else:
                        out.append("<tr><td><b><font color=\"#000000\">%s chapter %s</b></td><td></td></tr>\n"
                                   % (v, show_chapter))
        out.append("</table><br>\n")
        if book != "0" and string == "":
            rows, err = run_query(sql_book, sql_chapter)
            if err is not None:
                self._send(200, "".join(out) + "Can not execute query. MySQL said" + err)
                return
            out.append("<table border=\"0\" width=\"90%\" align=\"center\">\n")
            for i, text in enumerate(rows):
                out.append("<tr valign=\"baseline\"><td>%d</td><td align=\"left\">%s</td></tr>\n" % (i + 1, text))
        out.append(FOOT)
        self._send(200, "".join(out))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
