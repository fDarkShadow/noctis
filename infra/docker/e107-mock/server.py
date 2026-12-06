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

Modes (E107_MODE): vuln (0.7.20), patched (0.7.21).
E107_DIR (e.g. /e107) serves the install under a sub-directory.
E107_MAGIC_QUOTES=1 adds PHP magic_quotes_gpc backslashes to POST values.
"""
import hashlib
import html
import os
import re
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

    def do_GET(self):
        path = self._route()
        if path in (BASE + "/contact.php",):
            self._send(200, HEADER + contact_form() + FOOTER)
        elif path in (BASE + "/", BASE + "/index.php", BASE + "/news.php"):
            self._send(200, HEADER + "<div class='news'>Welcome to e107</div>\n" + FOOTER)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        path = self._route()
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("latin-1") if length else ""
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
