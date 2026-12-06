#!/usr/bin/env python3
"""Mock for SPIP < 1.8.2-e — CVE-2006-0517 (forum.php3 id_forum SQLi) and CVE-2006-0519
(inc-messforum.php3 full path disclosure), advisory ZRCSA-200601.

Vuln: forum.php3 / forum.php -> formulaires/inc-formulaire_forum.php3 runs
    SELECT titre FROM spip_forum WHERE id_forum=$id_forum AND statut='publie'
with id_forum pasted unquoted, and prefills the reply form's title with "> <titre>"
(value="&gt; <titre>" class="forml"); no row -> no form. A tiny evaluator emulates MySQL
for a UNION SELECT row (integers, a*b), with /**/ as separator, "%20" decoded to a space
and "/*" commenting out the rest. inc-messforum.php3 requested directly prints a PHP 4
fatal error naming /var/www/spip/inc-messforum.php3 (display_errors on).
Patched (1.8.2-e+): id_forum is forced to an integer (-1 -> no row -> no form), and
inc-messforum.php3 returns an empty page when called directly.
Reflect (TN honeypot): the raw id_forum is echoed into the title unevaluated, and every
*.php3 name gets a PHP-error lookalike naming that file.
Pd: forum.php3 as patched, inc-messforum.php3 as vuln (exercises the CVE-2006-0519 branch,
which the feed only reaches when the SQL injection is not confirmed).
SPIP_DIR (e.g. /spip) serves the application under a sub-directory.
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SPIP_MODE", "patched")
BASE = os.environ.get("SPIP_DIR", "").rstrip("/")
ROOT = "/var/www/spip" + BASE
FORUMS = {1: "Bienvenue sur le site"}

TOP = ("<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 4.01 Transitional//EN\">\n<html><head>"
       "<title>Mon site SPIP</title>\n<meta name=\"generator\" content=\"SPIP 1.8.2 d\" />\n"
       "<link rel=\"stylesheet\" href=\"spip_style.css\" type=\"text/css\" /></head><body>\n")
BOTTOM = "</body></html>\n"


class SqlError(Exception):
    pass


def ev(e):
    e = e.strip()
    m = re.fullmatch(r"(-?\d+)\s*\*\s*(-?\d+)", e)
    if m:
        return str(int(m.group(1)) * int(m.group(2)))
    if re.fullmatch(r"-?\d+", e):
        return e
    raise SqlError("syntax")


def titre_vuln(raw):
    """Rows of the forum query with id_forum pasted unquoted."""
    sql = raw.replace("/**/", " ")
    cut = sql.find("/*")
    tail_commented = cut >= 0
    if tail_commented:
        sql = sql[:cut]
    m = re.fullmatch(r"\s*(-?\d+)\s*", sql)
    if m:
        return FORUMS.get(int(m.group(1)))
    m = re.fullmatch(r"\s*(-?\d+)\s+union\s+(?:all\s+)?select\s+(.+?)\s*", sql, re.I | re.S)
    if m and tail_commented:
        first = FORUMS.get(int(m.group(1)))
        return first if first is not None else ev(m.group(2))
    raise SqlError("syntax")


def intval(v):
    m = re.match(r"\s*(-?\d+)", v or "")
    return int(m.group(1)) if m else 0


def form(titre):
    return ("<div class=\"formulaire\"><form action=\"forum.php3\" method=\"post\">\n"
            "<b>Titre :</b><br />\n<input type=\"text\" name=\"titre\" value=\"&gt; "
            + titre + "\" class=\"forml\" size=\"40\" /><br />\n"
            "<textarea name=\"texte\" class=\"forml\" rows=\"12\" cols=\"40\"></textarea>\n"
            "<input type=\"submit\" value=\"Voir ce message avant de le valider\" />"
            "</form></div>\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=iso-8859-1"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        path = url.path
        if path in (BASE + "/", BASE + "/index.php3"):
            return self._send(200, TOP + "<h1>Mon site SPIP</h1>" + BOTTOM)
        if path in (BASE + "/forum.php3", BASE + "/forum.php"):
            q = urllib.parse.parse_qs(url.query, keep_blank_values=True)
            raw = q.get("id_forum", [""])[0]
            if MODE == "reflect":
                return self._send(200, TOP + form(raw) + BOTTOM)
            if MODE == "vuln":
                try:
                    titre = titre_vuln(raw) if raw != "" else None
                except SqlError:
                    return self._send(200, TOP + "<tt><b>Erreur SQL</b></tt>" + BOTTOM)
            else:
                titre = FORUMS.get(intval(raw))
            return self._send(200, TOP + (form(titre) if titre is not None else "") + BOTTOM)
        if path == BASE + "/inc-messforum.php3":
            if MODE in ("vuln", "pd"):
                return self._send(200, "<br />\n<b>Fatal error</b>:  Call to undefined function:"
                                  "  lire_meta() in <b>" + ROOT + "/inc-messforum.php3</b>"
                                  " on line <b>14</b><br />\n")
            if MODE == "patched":
                return self._send(200, "")
        if MODE == "reflect" and path.endswith(".php3"):
            name = path.rsplit("/", 1)[-1]
            return self._send(200, "<br />\n<b>Warning</b>:  include(): Failed opening in <b>"
                              + ROOT + "/" + name + "</b> on line <b>3</b><br />\n")
        return self._send(404, "<h1>Not Found</h1>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
