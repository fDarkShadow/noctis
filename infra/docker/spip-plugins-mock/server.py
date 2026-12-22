#!/usr/bin/env python3
"""SPIP 4.4 with the referer_spam (CVE-2026-27743) and tickets (CVE-2026-27744) plugins.

SPIP_MODE:
  vuln     referer_spam 1.2.1 and tickets 4.3.2: the referer_spam_supprimer action honours an injected
           UNION SELECT SLEEP(n), and the ticket comment preview runs the PHP found in ticket_statut.
  patched  referer_spam 1.3.0 and tickets 4.3.3: the action answers 403, the preview escapes the value.
  closed   the vulnerable versions, on a database without SLEEP and with ticket comments closed to visitors
           (only /local/config.txt gives them away).
  waf      the vulnerable versions behind a filter that drops the connection on the probes
           (only /local/config.txt gives them away).
  reflect  a TN honeypot: patched versions, the action answers 204 at once and the preview echoes the raw
           value without running it.
SPIP_DIR (e.g. /spip) serves the site under a sub-directory.
As in SPIP, a client taken for a robot gets no anti-spam token (_jeton) and its preview is refused.
"""
import html
import os
import re
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("SPIP_MODE", "patched")
BASE = os.environ.get("SPIP_DIR", "").rstrip("/")
VULN = MODE in ("vuln", "closed", "waf")
PLUGINS = "spip(4.4.9),forum(3.1.14),zpip(2.1.0),%s" % (
    "referer_spam(1.2.1),tickets(4.3.2)" if VULN else "referer_spam(1.3.0),tickets(4.3.3)")
JETON = "5f0c9a1b" * 8
ARGS = "Qq1UXyBn1JJ7vKecqvsE+KEp8yKwj/IQjqSk=="


def token_allowed(handler):
    return "Mozilla" in handler.headers.get("User-Agent", "")


def ticket_page(jeton, preview=""):
    form = ""
    if MODE != "closed":
        hidden = "<input type='hidden' name='_jeton' value='%s' />" % jeton if jeton else ""
        form = (
            '<div class="formulaire_spip formulaire_forum ajax" id="formulaire_forum">%s'
            '<form action="%s/spip.php?page=ticket#formulaire_forum" method="post"><div>'
            "<input name='formulaire_action' type='hidden'\n\t\tvalue='forum'>"
            "<input name='formulaire_action_args' type='hidden'\n\t\tvalue='%s'>"
            "<input type='hidden' name='id_ticket' value='1' />%s"
            '<input type="submit" name="previsualiser_message" value="Pr&eacute;visualiser" />'
            "</div></form></div>"
        ) % (preview, BASE, ARGS, hidden)
    return ("<!DOCTYPE html><html><head><title>Ticket - Bug</title></head><body>"
            '<h1 class="h1 titre">Ticket <small>#1</small></h1>%s</body></html>' % form)


class Handler(BaseHTTPRequestHandler):
    server_version = "noctis-mock"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Composed-By", "SPIP 4.4.9 @ www.spip.net + http://spip.example/local/config.txt")
        if code != 204:
            self.send_header("Content-Type", ct)
            self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if code != 204:
            self.wfile.write(data)

    def _route(self):
        url = urllib.parse.urlsplit(self.path)
        return url.path, urllib.parse.parse_qs(url.query, keep_blank_values=True)

    def do_GET(self):
        path, q = self._route()
        if path == BASE + "/local/config.txt":
            return self._send(200, "Composed-By: SPIP 4.4.9 @ www.spip.net + " + PLUGINS, "text/plain")
        if path != BASE + "/spip.php":
            return self._send(404, "<h1>Not Found</h1>")
        if q.get("action") == ["referer_spam_supprimer"]:
            if MODE == "waf":
                self.close_connection = True
                return None
            if not VULN:
                return self._send(403, "<h1>Action interdite</h1>") if MODE == "patched" else self._send(204, "")
            m = re.fullmatch(r"noctisabsent' AND 1=0 UNION SELECT SLEEP\((\d)\) -- -", q.get("url", [""])[0])
            if m and MODE == "vuln":
                time.sleep(int(m.group(1)))
            return self._send(204, "")
        if q.get("page") == ["ticket"] and q.get("id_ticket") == ["1"]:
            return self._send(200, ticket_page(JETON if token_allowed(self) else ""))
        return self._send(404, "<h1>Erreur 404</h1>")

    def do_POST(self):
        path, q = self._route()
        if MODE == "waf":
            self.close_connection = True
            return None
        length = int(self.headers.get("Content-Length") or 0)
        form = urllib.parse.parse_qs(self.rfile.read(length).decode(errors="replace"), keep_blank_values=True)

        def field(name):
            return form.get(name, [""])[0]

        if path != BASE + "/spip.php" or q.get("page") != ["ticket"] or MODE == "closed":
            return self._send(404, "<h1>Erreur 404</h1>")
        valid = (field("formulaire_action") == "forum" and field("formulaire_action_args") == ARGS
                 and field("_jeton") == JETON and token_allowed(self) and field("previsualiser_message")
                 and len(field("texte")) >= 10 and len(field("titre")) >= 3
                 and not field("nobot") and not field("email_nobot"))
        if not valid:
            return self._send(200, ticket_page(JETON, '<div class="reponse_formulaire_erreur">Erreur</div>'))
        status = field("ticket_statut")
        if MODE == "vuln":
            # the template engine runs the PHP left in the preview (only the feed's print of a product is emulated)
            status = re.sub(r"<\?php echo 'NOCTIS'\.\((\d+)\*(\d+)\)\.'END'; \?>",
                            lambda m: "NOCTIS%dEND" % (int(m.group(1)) * int(m.group(2))), status)
        elif MODE == "patched":
            status = html.escape(status)
        preview = '<input type="hidden" name="ticket_statut" value="%s" />' % status
        return self._send(200, ticket_page(JETON, preview))


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
