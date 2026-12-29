#!/usr/bin/env python3
"""AndSoft e-TMS mock: pages that write query parameters into hidden fields."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("ETMS_MODE", "patched")  # vuln | patched | catchall | other

PAGES = {
    "/clt/loginfrm_lve.asp": ["l", "demo", "demo2", "tntlogin", "uo", "suppconn"],
    "/clt/loginfrm_mng.asp": ["l", "demo", "demo2", "tntlogin", "uo", "suppconn"],
    "/clt/loginfrm_mol.asp": ["l", "demo", "demo2", "tntlogin", "uo", "suppconn"],
    "/clt/loginfrm_mon.asp": ["l", "demo", "demo2", "tntlogin", "uo", "suppconn"],
    "/clt/loginfrm_mrk.asp": ["l", "demo", "demo2", "tntlogin", "uo", "suppconn"],
    "/lib/asp/alert.asp": ["m"],
    "/clt/resetpassword.asp": ["l"],
    "/clt/changepassword.asp": ["l", "reset"],
    "/clt/track_request.asp": ["l"],
    "/clt/loginfrm.asp": ["l", "demo", "demo2", "tntlogin", "uo", "suppconn"],
    "/clt/loginfrm_djo.asp": ["l", "demo", "demo2", "tntlogin", "uo", "suppconn"],
    "/clt/loginfrm_lxa.asp": ["l", "demo", "demo2", "tntlogin", "uo", "suppconn"],
    "/clt/loginfrm_bet.asp": ["l", "demo", "demo2", "tntlogin", "uo", "suppconn"],
    "/clt/loginfrm_original.asp": ["l", "demo", "demo2", "tntlogin", "uo", "suppconn"],
    "/clt/loginfrm_cat.asp": ["l", "demo", "demo2", "tntlogin", "uo", "suppconn"],
    "/clt/loginfrm_con.asp": ["l", "demo", "demo2", "tntlogin", "uo", "suppconn"],
    "/clt/loginfrm_sil.asp": ["l", "demo", "demo2", "tntlogin", "uo", "suppconn"],
    "/clt/loginfrm_tp.asp": ["l", "demo", "demo2", "tntlogin", "uo", "suppconn"],
    "/clt/loginfrm_von.asp": ["l", "demo", "demo2", "tntlogin", "uo", "suppconn"],
    "/clt/loginfrm_catold.asp": ["l", "demo", "demo2", "tntlogin", "uo", "suppconn"],
    "/clt/loginfrm_cylog.asp": ["l", "demo", "demo2", "tntlogin", "uo", "suppconn"],
    "/clt/loginfrm_delcroix.asp": ["l", "demo", "demo2", "tntlogin", "uo", "suppconn"],
    "/clt/loginfrm_dhl.asp": ["l", "demo", "demo2", "tntlogin", "uo", "suppconn"],
    "/clt/loginfrm_dlg.asp": ["l", "demo", "demo2", "tntlogin", "uo", "suppconn"],
    "/clt/loginfrm_ek.asp": ["l", "demo", "demo2", "tntlogin", "uo", "suppconn"],
    "/clt/loginfrm_fcc.asp": ["l", "demo", "demo2", "tntlogin", "uo", "suppconn"],
    "/clt/loginfrm_lf.asp": ["l", "demo", "demo2", "tntlogin", "uo", "suppconn"],
    "/clt/loginfrm_lt.asp": ["l", "demo", "demo2", "tntlogin", "uo", "suppconn"],
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        if MODE != "other":
            self.send_header("Set-Cookie", "ASPSESSIONIDQASCDRAB=MOCK; path=/")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        # IIS matches paths and parameter names without regard to case.
        query = {k.lower(): v for k, v in parse_qsl(url.query)}
        names = PAGES.get(url.path.lower())
        if MODE == "catchall":
            names = list(query)
        if names is None:
            self._send(404, "<html><body>Not found</body></html>")
            return
        fields = ""
        for name in names:
            value = query.get(name, "")
            if MODE == "patched":
                value = html.escape(value, quote=True)
            fields += f'<input type="hidden" name="{name}" value="{value}">'
        title = "Portal" if MODE == "other" else "e-TMS"
        self._send(200, f"<html><head><title>{title}</title></head><body><form>{fields}</form></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
