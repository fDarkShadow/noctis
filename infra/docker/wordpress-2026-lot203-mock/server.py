#!/usr/bin/env python3
"""Five WordPress plugins with an unauthenticated SQL injection (CVE-2026-89285/89287/89297/89299/89302).

LOT203_APP:  datalist | aspl | loja | verify | vote
LOT203_MODE: vuln | patched (newer readme, injected text treated as data) | other (same paths, another plugin)
LOT203_SAFE: "1" keeps the affected version but neutralises the injection (version-only fallback)
"""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

APP = os.environ.get("LOT203_APP", "datalist")
MODE = os.environ.get("LOT203_MODE") or os.environ.get("LOT203_BUILD", "patched")
INJECTABLE = MODE == "vuln" and os.environ.get("LOT203_SAFE", "") != "1"

# app -> (slug, readme head, affected version)
APPS = {
    "datalist": ("datalistit", "=== Datalist it ===\n", "0.0.3"),
    "aspl": ("aspl-product-quotation", "=== ASPL Product Quotation  ===\n", "1.0"),
    "loja": ("loja-automatica", "\ufeff=== Plugin Name ===\nContributors: Eneas Gesing\n", "1.0"),
    "verify": ("wp-verify-api", "=== WP Verify API ===\n", "1.0.3"),
    "vote": ("post-voting-system", None, "1.0"),
}
SLUG, HEAD, VERSION = APPS[APP]
if MODE == "patched":
    VERSION = "9.9.0"
if MODE == "other" and HEAD:
    HEAD = "=== Another Plugin ===\nContributors: someone\n"

VOTE_JS = """jQuery( document ).ready( function(){
\tjQuery.ajax({ url:ajax_object.ajax_url, method:'get', data:{ action:'count_vote_062613', id:ajax_object.id } });
});
"""
SUBQUERY = re.compile(r"\(SELECT 0 FROM \(SELECT SLEEP\((\d)\)\)x\)")


def sleep_of(value, pattern):
    m = pattern.fullmatch(value) if INJECTABLE else None
    if m:
        time.sleep(int(m.group(1)))
    return m is not None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.route({})

    def do_POST(self):
        size = int(self.headers.get("Content-Length") or 0)
        self.route(parse_qs(self.rfile.read(size).decode(), keep_blank_values=True))

    def route(self, form):
        url = urlsplit(self.path)
        params = {k: v[0] for k, v in {**parse_qs(url.query), **form}.items()}
        path, action = url.path, params.get("action")

        if HEAD and path == "/wp-content/plugins/%s/readme.txt" % SLUG:
            return self.reply(200, "%sStable tag: %s\n" % (HEAD, VERSION), "text/plain")
        if APP == "vote" and MODE != "other" and path == "/wp-content/plugins/post-voting-system/js/post-voting-system-ajax-counter.js":
            return self.reply(200, VOTE_JS, "application/javascript")
        if MODE == "other":
            return self.reply(404, "Not found")

        if APP == "datalist" and path == "/wp-admin/admin-ajax.php" and action == "dli_fronted_action":
            m = re.fullmatch(r"(\d+)\*(\d+) AS n FROM \(SELECT 1\) AS t -- ", params.get("table[columns]", ""))
            if INJECTABLE and m:
                product = str(int(m.group(1)) * int(m.group(2)))
                return self.reply(200, json.dumps({"records": [[product]], "header": None, "result": True}, separators=(",", ":")))
            return self.reply(200, '{"result":false,"error":"Missing Content"}')

        if APP == "aspl" and path == "/wp-admin/admin-ajax.php" and action == "aspl_wpq_fuction_update_status":
            sleep_of(params.get("quote_id", ""), SUBQUERY)
            return self.reply(200, '"0"')

        if APP == "loja" and path == "/wp-admin/admin-post.php" and action == "campaign-run":
            sleep_of(params.get("id", ""), re.compile(r"999999999\+" + SUBQUERY.pattern))
            return self.reply(400, "")

        if APP == "verify" and path == "/" and params.get("rest_route") == "/wva/v1/verify":
            m = re.fullmatch(r"x' UNION SELECT IF\((\d+)\*(\d+)=(\d+),1,0\) ORDER BY 1 DESC -- -", params.get("verify", ""))
            true = INJECTABLE and m is not None and int(m.group(1)) * int(m.group(2)) == int(m.group(3))
            return self.reply(200, "true" if true else "false", "application/json")

        if APP == "vote" and path == "/wp-admin/admin-ajax.php" and action == "count_vote_062613":
            if sleep_of(params.get("id", ""), re.compile(r"0 UNION SELECT 1,2,SLEEP\((\d)\) -- ")):
                return self.reply(200, '{"response":"error"}')
            return self.reply(200, '{"response":"1"}')

        return self.reply(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
