#!/usr/bin/env python3
# Mock for Tiki Wiki CMS Groupware installed under /tiki — tiki-calendar.php viewmode
# code injection (CVE-2025-34113). The calendar navigation template splices viewmode into
# {button _selected="'$viewmode' == 'day'"}, and function.button.php runs
# eval('$selected =' . $cond . ';'). The mock evaluates that statement for the one injected
# shape the feed sends, ';exit("<text>".(<a>*<b>));$a=' (PHP stops and prints the text and
# the computed product).
#
#   vuln       : the injection executes (reply = "<text><a*b>").
#   patched    : viewmode is validated against the known modes, calendar page renders.
#   reflector  : viewmode is echoed unescaped into the page but never evaluated — the
#                literal request text is in the reply, the product is not (must not be reported).
#   nocalendar : the calendar feature is off — tiki-calendar.php answers a feature error.
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs
from mocklib import serve

MODE = os.environ.get("TIKIWIKI_MODE", "patched")

BASE = "/tiki"
MODES = ("day", "week", "month", "quarter", "semester", "year")
INJECT = re.compile(r"""^';exit\("([^"]*)"\.\((\d+)\*(\d+)\)\);\$a='$""")

HEAD = ("<!DOCTYPE html><html><head><meta name=\"generator\" content=\"Tiki Wiki CMS Groupware\">"
        "<title>Calendar : Tiki Wiki CMS Groupware</title></head><body>")
FOOT = "<div id=\"powered\">Powered by Tiki Wiki CMS Groupware</div></body></html>\n"


def calendar(vm, reflect=False):
    nav = "".join('<a class="button%s" href="?viewmode=%s">%s</a>' %
                  (" buttonon" if vm == m else "", m, m.title()) for m in ("day", "week", "month"))
    echo = "<p>View: %s</p>" % vm if reflect else ""
    return HEAD + "<div id=\"calendar\">" + nav + echo + "</div>" + FOOT


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlparse(self.path)
        if u.path == BASE + "/tiki-calendar.php":
            if MODE == "nocalendar":
                self._send(200, HEAD + "<div class=\"error\">Feature disabled: calendar</div>" + FOOT)
                return
            vm = (parse_qs(u.query).get("viewmode") or ["month"])[0]
            if MODE == "vuln":
                m = INJECT.match(vm)
                if m:
                    # eval('$selected =' . "'<vm>' == 'day';") -> exit("<text>".(a*b))
                    self._send(200, m.group(1) + str(int(m.group(2)) * int(m.group(3))))
                    return
            elif MODE == "patched":
                if vm not in MODES:
                    vm = "month"
            self._send(200, calendar(vm, reflect=(MODE == "reflector")))
        elif u.path in ("/", BASE + "/", BASE + "/tiki-index.php"):
            self._send(200, HEAD + "Welcome" + FOOT)
        else:
            self._send(404, "Not found")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
