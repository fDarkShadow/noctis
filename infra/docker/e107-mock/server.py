#!/usr/bin/env python3
"""Mock for e107 0.7.20 — contact.php [php] BBCode code execution (CVE-2010-2099).

Follows the real source (github.com/e107inc/e107, tags v0.7.20 / v0.7.21):

- contact.php (both): require class2.php, then HEADERF (the theme header is printed),
  then on POST send-contactus:
    $sender_name = $tp->toEmail($_POST['author_name'], TRUE, "rawtext");
  before any CAPTCHA / field check. On error the form page shows a JS alert with the
  messages (body < 15 chars, subject < 2 chars, no "@" in the e-mail) and the form,
  whose author_name field is refilled with the posted value (escaped).
- 0.7.20 toEmail(): stripslashes under magic quotes, then toHTML($text, TRUE, mods):
  the BBCode handler splits on "[word...]" tags and runs e107_files/bbcode/php.bb on
  the text between [php] and [/php]: &quot; &#039; &#036; <br /> -&gt; are turned
  back into " ' $ newline -> and the text is eval()ed inside ob_start(); exit() in it
  flushes the buffer and ends the request.
- 0.7.21 toEmail() (fixed): posted text has "[php" replaced by "&#91;php" first, so the
  block is never parsed.

PHP is emulated, never run: only exit(md5(A*B)); / echo md5(A*B); with integer A, B
and phpinfo(); are understood; anything else is a parse error.

Modes (E107_MODE): vuln (0.7.20), patched (0.7.21), resetcore_vuln (0.6173),
resetcore_patched (0.6174+ resetcore with the user name escaped).

e107_files/resetcore.php (CVE-2005-3521), from the real source (tags v0.6.17 / v0.7.0):
- 0.617x: the "usubmit" login runs
    SELECT * FROM <prefix>user WHERE user_name='$a_name' AND user_password='<md5>' AND user_perms=0
  with $_POST['a_name'] concatenated as is; a row prints the method selection form
  ("Reset core to default values"), no row or a failed query prints "Administrator not
  found in database ...". The query runs for real on an in-memory SQLite table.
- resetcore_patched: same page, a_name escaped (addslashes, "/*" removed) before the query.
- 0.7.x (vuln / patched modes): resetcore.php redirects to resetcore/resetcore.php, which
  is disabled until the admin edits it ("Currently disabled").
e107_plugins/easyshop/easyshop.php (CVE-2008-4786, EasyShop plugin for e107 0.7.13), modes
easyshop_vuln / easyshop_patched: the page title is "e107 Powered Website: EasyShop";
`?choose_category=1&category_id=N` runs `SELECT ... WHERE category_id = N` (N concatenated
as is when vulnerable, int()-cast when patched) on an in-memory SQLite table; rows print the
product list, none prints "No products available".
e107_plugins/alternate_profiles/newuser.php (CVE-2008-4785), modes altprof_vuln / altprof_patched:
`?id=N` runs `SELECT * FROM alt_profiles WHERE id = N` (31 columns, N concatenated as is when
vulnerable, int()-cast when patched) on an in-memory SQLite table and prints column 2 (the
user name) in the profile page; CONCAT()/CHAR() are provided like MySQL's.
e107 email.php (CVE-2009-3444), modes referer_vuln (0.7.16) / referer_patched (0.7.17+): `email.php?news.1`
prints the "send to a friend" form; 0.7.16 writes $_SERVER['HTTP_REFERER'] raw into the hidden
`referer` input (value in single quotes), 0.7.17 runs strip_tags(urldecode(html_entity_decode(...))).
E107_DIR (e.g. /e107) serves the install under a sub-directory.
E107_MAGIC_QUOTES=1 adds PHP magic_quotes_gpc backslashes to POST values.
"""
import hashlib
import html
import os
import re
import sqlite3
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("E107_MODE", "patched")
BASE = os.environ.get("E107_DIR", "").rstrip("/")
MAGIC = os.environ.get("E107_MAGIC_QUOTES", "") == "1"

HEADER = (
    "<?xml version='1.0' encoding='utf-8' ?>\n"
    "<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.1//EN\" \"http://www.w3.org/TR/xhtml11/DTD/xhtml11.dtd\">\n"
    "<html xmlns='http://www.w3.org/1999/xhtml' xml:lang=\"en\">\n<head>\n"
    "<title>e107 Powered Website :: Contact Us</title>\n"
    "<meta http-equiv='content-type' content='text/html; charset=utf-8' />\n"
    "<meta http-equiv='content-style-type' content='text/css' />\n"
    "<link rel='stylesheet' href='" + BASE + "/e107_themes/reline/style.css' type='text/css' media='all' />\n"
    "<script type='text/javascript' src='" + BASE + "/e107_files/e107.js'></script>\n"
    "</head>\n<body>\n<div id='header'><h1>e107 Powered Website</h1></div>\n<div id='content'>\n"
)
FOOTER = (
    "</div>\n<div id='footer'>This site is powered by "
    "<a href='http://e107.org/' rel='external'>e107</a>, which is released under the "
    "terms of the GNU GPL License.</div>\n</body>\n</html>\n"
)


def contact_form(name=""):
    return (
        "<form action='" + BASE + "/contact.php' method='post' id='contactForm' >\n"
        "<table style='width:100%' cellpadding='0' cellspacing='0'>\n"
        "<tr><td>Your Name<br /><input type='text' name='author_name' size='30' "
        "class='tbox' value=\"" + html.escape(name, quote=True) + "\" /></td></tr>\n"
        "<tr><td>Your Email Address<br /><input type='text' name='email_send' size='30' class='tbox' value=\"\" /></td></tr>\n"
        "<tr><td>Subject<br /><input type='text' name='subject' size='30' class='tbox' value=\"\" /></td></tr>\n"
        "<tr><td>Message<br /><textarea cols='50' rows='10' name='body' class='tbox'></textarea></td></tr>\n"
        "<tr><td><input type='submit' name='send-contactus' value=\"Send Email\" class='button' /></td></tr>\n"
        "</table>\n</form>\n"
    )


def run_php(code):
    """Emulated eval(): returns (output, stopped)."""
    code = code.strip()
    m = re.fullmatch(r"(exit|die|echo)\s*\(?\s*md5\s*\(\s*(\d+)\s*\*\s*(\d+)\s*\)\s*\)?\s*;", code)
    if m:
        product = int(m.group(2)) * int(m.group(3))
        return hashlib.md5(str(product).encode()).hexdigest(), m.group(1) != "echo"
    if re.fullmatch(r"phpinfo\(\)\s*;\s*(die\(\)\s*;)?", code):
        return "<title>phpinfo()</title><h1>PHP Version 5.2.17</h1>", "die" in code
    return "<br />\n<b>Parse error</b>:  syntax error in <b>" + "/var/www/html" + BASE + \
        "/e107_handlers/bbcode_handler.php(97) : eval()'d code</b> on line <b>1</b><br />\n", True


def to_email(text):
    """0.7.20 / 0.7.21 toEmail(): returns (rendered text, output printed, stopped)."""
    if MAGIC:
        text = re.sub(r"\\(.)", r"\1", text)
    if MODE != "vuln":
        return text.replace("[php", "&#91;php").replace("[PHP", "&#91;PHP"), "", False
    out = ""
    for m in re.finditer(r"\[php\](.*?)\[/php\]", text, re.I | re.S):
        inner = m.group(1)
        if "[" in inner:  # the BBCode splitter cuts the block on any [word] tag
            continue
        for a, b in (("&quot;", '"'), ("&#039;", "'"), ("&#036;", "$"), ("<br />", "\n"), ("-&gt;", "->")):
            inner = inner.replace(a, b)
        printed, stopped = run_php(inner)
        out += printed
        if stopped:
            return "", out, True
    return text, out, False


RC_HEAD = (
    "<?xml version='1.0' encoding='iso-8859-1' ?>\n"
    "<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.1//EN\" \"http://www.w3.org/TR/xhtml11/DTD/xhtml11.dtd\">\n"
    "<html xmlns=\"http://www.w3.org/1999/xhtml\">\n<head>\n<title><e107 resetcore></title>\n"
    "<link rel=\"stylesheet\" href=\"../e107_docs/style.css\" />\n"
    "<meta http-equiv=\"Content-Type\" content=\"text/html; charset=iso-8859-1\" />\n"
    "</head>\n<body>\n\n<div class='mainbox'>\n\n"
    "<a href=\"http://e107.org\"><img src=\"../e107_images/logo.png\" alt=\"Logo\" style=\"border:0\" /></a>\n"
    "<br /><br />\n<span class=\"smalltext\">Steve Dunstan 2002-2004. See gpl.txt for license details.</span><br /><br /><br />\n\n\n"
)
RC_LOGIN = (
    "<span class='headertext2'>\nThis is the e107 resetcore utility. It allows you to completely rebuild your core if it "
    "becomes corrupt, or to restore a backup, or to change core settings manually.</span><br /><br /><br /><br />\n\n"
    "<span class='headertext'>Please enter your main administrator username and password to continue ...</span><br /><br />\n"
    "<form method='post' action='" + BASE + "/e107_files/resetcore.php'>\n<table style='width:95%'>\n"
    "<tr>\n<td style='width:50%; text-align:right;' class='mediumtext'>Main administrator name:</td>\n<td style='width:50%'>\n"
    "<input class='tbox' type='text' name='a_name' size='30' value='' maxlength='100' />\n</td>\n</tr>\n"
    "<tr>\n<td style='width:50%; text-align:right;' class='mediumtext'>Main administrator Password:</td>\n<td style='width:50%'>\n"
    "<input class='tbox' type='password' name='a_password' size='30' value='' maxlength='100' />\n</td>\n</tr>\n"
    "<tr>\n<td colspan='2' style='text-align:center'>\n<br />\n"
    "<input class='button' type='submit' name='usubmit' value='Continue' />\n</td>\n</tr>\n</table>\n<br />\n</div>\n</body>\n</html>"
)
RC_END = "<br /></div></body></html>"


def resetcore_login(a_name, a_password):
    """0.617x usubmit query, run on a real (SQLite) table. Returns the matched row or None."""
    if MODE == "resetcore_patched":
        # addslashes() for MySQL; SQLite has no backslash escape, so double the quote instead
        a_name = a_name.replace("/*", "").replace("'", "''")
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE e107_user (user_id INTEGER, user_name TEXT, user_password TEXT, user_perms TEXT)")
    db.execute("INSERT INTO e107_user VALUES (1, 'admin', ?, '0')", (hashlib.md5(b"s3cr3t-admin-pw").hexdigest(),))
    db.execute("INSERT INTO e107_user VALUES (2, 'jdoe', ?, '')", (hashlib.md5(b"jdoe-pw").hexdigest(),))
    sql = ("SELECT * FROM e107_user WHERE user_name='" + a_name + "' AND user_password='"
           + hashlib.md5(a_password.encode("latin-1")).hexdigest() + "' AND user_perms=0")
    try:
        return db.execute(sql).fetchone()
    except sqlite3.Error:
        return None  # mysql_query() returned FALSE
    finally:
        db.close()


def resetcore_page(form):
    if "usubmit" not in form:
        return RC_HEAD + RC_LOGIN
    a_name = form.get("a_name", [""])[0]
    a_password = form.get("a_password", [""])[0]
    if resetcore_login(a_name, a_password):
        return (RC_HEAD + "<span class='headertext2'><b>Please select which method you want to use, then click the "
                "button to proceed ...</b></span><br /><br /><br /><br />\n<div style='text-align:center'>\n"
                "<form method='post' action='" + BASE + "/e107_files/resetcore.php'>\n"
                "<input type='radio' name='mode' value='1'> <span class='headertext'>Manually edit core values</span><br />\n"
                "<input type='radio' name='mode' value='2'> <span class='headertext'>Reset core to default values</span><br /> "
                "<span class='headertext'>[ No core backup found - unable to restore core ]</span><br /><br />"
                "<input class='button' type='submit' name='reset_core_sub' value='Select method then click here to continue' />\n\n"
                "<input type='hidden' name='a_name' value='" + a_name + "' />\n"
                "<input type='hidden' name='a_password' value='" + hashlib.md5(a_password.encode("latin-1")).hexdigest() + "' />\n\n"
                "</form>\n</div>" + RC_END)
    return (RC_HEAD + "<br /><br /><div style='text-align:center'><span class='headertext'><b>Administrator not found in "
            "database / incorrect password / insufficient permissions - aborting.</b><br /></span></div><br />" + RC_END)


def easyshop_page(query):
    """easyshop.php?choose_category=1&category_id=N (CVE-2008-4786)."""
    q = urllib.parse.parse_qs(query, keep_blank_values=True)
    cat = q.get("category_id", ["1"])[0]
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE easyshop_items (item_id INTEGER, category_id INTEGER, name TEXT)")
    db.executemany("INSERT INTO easyshop_items VALUES (?,?,?)",
                   [(1, 1, "Mug"), (2, 1, "T-shirt"), (3, 2, "Poster")])
    if MODE == "easyshop_patched":
        m = re.match(r"\s*(-?\d+)", cat)
        cat = m.group(1) if m else "0"
    try:
        rows = db.execute("SELECT name FROM easyshop_items WHERE category_id = " + cat).fetchall()
    except sqlite3.Error:
        rows = []
    body = ("<html><head><title>e107 Powered Website: EasyShop</title></head><body>\n"
            "<div class='easyshop'>\n")
    if rows:
        body += "".join("<div class='easyshop_item'>" + html.escape(r[0]) + "</div>\n" for r in rows)
    else:
        body += "<div>No products available</div>\n"
    return body + "</div>\n</body></html>\n"


def altprof_page(query):
    """alternate_profiles/newuser.php?id=N (CVE-2008-4785)."""
    q = urllib.parse.parse_qs(query, keep_blank_values=True)
    ident = q.get("id", ["1"])[0]
    db = sqlite3.connect(":memory:")
    db.create_function("concat", -1, lambda *a: "".join(str(x) for x in a))
    cols = ["id"] + ["c%d" % i for i in range(2, 32)]
    db.execute("CREATE TABLE alt_profiles (%s)" % ",".join(cols))
    db.execute("INSERT INTO alt_profiles VALUES (%s)" % ",".join(["1", "'admin'"] + [str(i) for i in range(3, 32)]))
    if MODE == "altprof_patched":
        m = re.match(r"\s*(-?\d+)", ident)
        ident = m.group(1) if m else "0"
    try:
        rows = db.execute("SELECT * FROM alt_profiles WHERE id = " + ident).fetchall()
    except sqlite3.Error:
        rows = []
    body = "<html><head><title>e107 Powered Website :: New users</title></head><body>\n<div class='newuser'>\n"
    if rows:
        body += "<div class='profile'>Profile: " + html.escape(str(rows[0][1])) + "</div>\n"
    else:
        body += "<div>No such user</div>\n"
    return body + "</div>\n</body></html>\n"


def email_page(referer):
    """email.php?news.1 (CVE-2009-3444): the Referer header goes into a hidden input."""
    if MODE == "referer_patched":
        r = urllib.parse.unquote(html.unescape(referer))
        referer = re.sub(r"<[^>]*>?", "", r)
    return (HEADER.replace("Contact Us", "Email a friend") + "<div class='tablerender'>\n"
            "<form method='post' action='" + BASE + "/email.php?news.1'>\n<table>\n"
            "<tr><td>Your name</td><td><input class='tbox' type='text' name='author_name' size='60' value='' maxlength='100' /></td></tr>\n"
            "<tr><td>Comment</td><td><textarea class='tbox' name='comment' cols='70' rows='4'>I thought you might like this item at My Site (http://localhost/)\n</textarea></td></tr>\n"
            "<tr><td>Friend's email</td><td><input class='tbox' type='text' name='email_send' size='60' value='' maxlength='100' /></td></tr>\n"
            "<tr><td></td><td><input class='button' type='submit' name='emailsubmit' value='Send Email' />\n"
            "<input type='hidden' name='referer' value='" + referer + "' />\n</td></tr>\n"
            "</table>\n</form>\n</div>\n" + FOOTER)


RC_DISABLED = (
    "<?xml version='1.0' encoding='iso-8859-1' ?>\n<html><head><title><e107 resetcore></title></head><body>\n"
    "<div class='mainbox'>\n<span class='headertext'>e107 Reset Core Utility</span>\n<br />\n"
    "<span class='headertext2'>Currently disabled. To enable please open this file in a text editor and follow "
    "the instructions to activate.</span>"
)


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

    def _route(self):
        return urllib.parse.urlsplit(self.path).path

    def _resetcore(self, path, form):
        """True when the request was for a resetcore page (answered here)."""
        if path == BASE + "/e107_files/resetcore.php":
            if MODE.startswith("resetcore_"):
                self._send(200, resetcore_page(form), "text/html")
            else:  # 0.7.x
                self.send_response(302)
                self.send_header("Location", BASE + "/e107_files/resetcore/resetcore.php")
                self.send_header("Content-Length", "0")
                self.end_headers()
            return True
        if path == BASE + "/e107_files/resetcore/resetcore.php" and not MODE.startswith("resetcore_"):
            self._send(200, RC_DISABLED, "text/html")
            return True
        return False

    def do_GET(self):
        path = self._route()
        if self._resetcore(path, {}):
            return
        if path == BASE + "/e107_plugins/easyshop/easyshop.php" and MODE.startswith("easyshop_"):
            self._send(200, easyshop_page(urllib.parse.urlsplit(self.path).query))
        elif path == BASE + "/e107_plugins/alternate_profiles/newuser.php" and MODE.startswith("altprof_"):
            self._send(200, altprof_page(urllib.parse.urlsplit(self.path).query), "text/html")
        elif path == BASE + "/email.php" and MODE.startswith("referer_"):
            if urllib.parse.urlsplit(self.path).query:
                self._send(200, email_page(self.headers.get("Referer", "")))
            else:
                self.send_response(302)
                self.send_header("Location", BASE + "/index.php")
                self.send_header("Content-Length", "0")
                self.end_headers()
        elif path in (BASE + "/contact.php",):
            self._send(200, HEADER + contact_form() + FOOTER)
        elif path in (BASE + "/", BASE + "/index.php", BASE + "/news.php"):
            self._send(200, HEADER + "<div class='news'>Welcome to e107</div>\n" + FOOTER)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        path = self._route()
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("latin-1") if length else ""
        if self._resetcore(path, urllib.parse.parse_qs(raw, keep_blank_values=True, encoding="latin-1")):
            return
        if path != BASE + "/contact.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        form = urllib.parse.parse_qs(raw, keep_blank_values=True)
        if MAGIC:
            form = {k: [re.sub(r"([\\'\"])", r"\\\1", v) for v in vals] for k, vals in form.items()}
        if "send-contactus" not in form:
            self._send(200, HEADER + contact_form() + FOOTER)
            return
        name = form.get("author_name", [""])[0]
        _, printed, stopped = to_email(name)
        page = HEADER + printed
        if stopped:
            self._send(200, page)
            return
        errors = []
        if len(form.get("body", [""])[0].strip()) < 15:
            errors.append("Message field too short.")
        if len(form.get("subject", [""])[0].strip()) < 2:
            errors.append("Subject field too short.")
        if "@" not in form.get("email_send", [""])[0].strip()[1:]:
            errors.append("Please enter a valid email address.")
        page += "<script type='text/javascript'>alert('" + "\\n".join(errors) + "');</script>\n"
        self._send(200, page + contact_form(re.sub(r"\\(.)", r"\1", name) if MAGIC else name) + FOOTER)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
