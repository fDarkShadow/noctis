#!/usr/bin/env python3
"""WordPress mock for the Quiz Maker, Survey Maker and Filter & Grids CVEs of 2025.

PLUGIN: quiz-maker, survey-maker or ymc-smart-filter. PLUGIN_VERSION: the release in the readme.
MOCK_MODE: vuln, patched, other (another product), hidden (no quiz page), prefix via MOCK_PREFIX.
MOCK_DELAY=all makes every search slow (a slow site, not an injection)."""
import base64
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PLUGIN = os.environ.get("PLUGIN", "quiz-maker")
MODE = os.environ.get("MOCK_MODE", "patched")
VERSION = os.environ.get("PLUGIN_VERSION") or ""
PREFIX = os.environ.get("MOCK_PREFIX", "")
DEFAULTS = {
    "quiz-maker": {"vuln": "6.7.0.56", "patched": "6.7.0.81", "name": "Quiz Maker"},
    "survey-maker": {"vuln": "5.1.6.3", "patched": "5.1.6.4", "name": "Survey Maker"},
    "ymc-smart-filter": {"vuln": "3.2.0", "patched": "3.3.4", "name": "Filter & Grids"},
}
NONCE = "5eabc8b7ac"


def release():
    return VERSION or DEFAULTS[PLUGIN]["patched" if MODE == "patched" else "vuln"]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _route(self):
        parts = urlsplit(self.path)
        if not parts.path.startswith(PREFIX):
            return None, {}
        return parts.path[len(PREFIX):] or "/", parse_qs(parts.query)

    def _home(self):
        if PLUGIN != "ymc-smart-filter" or MODE == "other":
            return "<html><body>Welcome</body></html>"
        return ("<html><head><script>\nvar _smart_filter_object = {\"ajax_url\":\"/wp-admin/admin-ajax.php\","
                "\"nonce\":\"" + NONCE + "\",\"current_page\":\"1\"};\n</script></head><body></body></html>")

    def _quiz_page(self):
        patched = release() >= "6.7.0.66"
        answers = {} if patched else {"question_answer": {"1": "0", "2": "0", "3": "1"}}
        blob = base64.b64encode(json.dumps(answers or [], separators=(",", ":")).encode()).decode()
        public = "\"nonce\":\"" + NONCE + "\"," if patched else ""
        return ("<html><head><script src=\"/wp-content/plugins/quiz-maker/public/js/quiz-maker-public-ajax.js\"></script>"
                "<script>var quiz_maker_ajax_public = {" + public + "\"ajax_url\":\"/wp-admin/admin-ajax.php\"};</script>"
                "</head><body><script>\nif(typeof window.quizOptions_1 === 'undefined'){ window.quizOptions_1 = []; }\n"
                "window.quizOptions_1['1'] = '" + blob + "';\n</script></body></html>")

    def do_GET(self):
        path, query = self._route()
        if path is None:
            return self._send(404, "Not found")
        name = DEFAULTS[PLUGIN]["name"]
        if path in ("/wp-content/plugins/%s/README.txt" % PLUGIN, "/wp-content/plugins/%s/readme.txt" % PLUGIN):
            if MODE == "other":
                return self._send(200, "=== Some Other Plugin ===\nStable tag: 1.0.0\n", "text/plain")
            tag = "trunk" if PLUGIN == "ymc-smart-filter" else release()
            return self._send(200, "=== %s ===\nContributors: noctis\nVersion: %s\nStable tag: %s\n" %
                              (name, release(), tag), "text/plain")
        if PLUGIN == "quiz-maker" and MODE not in ("other", "hidden"):
            if path == "/" and query.get("rest_route") == ["/wp/v2/search"]:
                url = "http://%s%s/math-quiz/" % (self.headers.get("Host"), PREFIX)
                return self._send(200, json.dumps([{"id": 6, "url": url}]).replace("/", "\\/"), "application/json")
            if path == "/math-quiz/":
                return self._send(200, self._quiz_page())
        if path == "/":
            return self._send(200, self._home())
        return self._send(404, "Not found")

    def do_POST(self):
        path, _ = self._route()
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"), keep_blank_values=True)
        action = form.get("action", [""])[0]
        if MODE == "other" or path != "/wp-admin/admin-ajax.php":
            return self._send(400, "0")
        if PLUGIN == "quiz-maker" and action == "ays_quiz_check_answer" and release() >= "6.7.0.66":
            if form.get("_ajax_nonce") != [NONCE]:
                return self._send(403, "-1")
            if release() >= "6.7.0.81" and form.get("quiz_id") == ["0"]:
                return self._send(200, '{"success":false,"data":{"message":"Invalid request"}}', "application/json")
            return self._send(200, '{"success":true,"data":{"correct":false,"question_answer":false}}',
                              "application/json")
        if PLUGIN == "ymc-smart-filter" and action == "ymc_autocomplete_search":
            if form.get("nonce_code") != [NONCE]:
                return self._send(200, "")
            phrase = form.get("phrase", [""])[0]
            pause = re.search(r"^/\*'\)\*/1\)\)\) and 0 or \(select 0 from \(select sleep\((\d+)\)\) x\) #$", phrase)
            if os.environ.get("MOCK_DELAY") == "all":
                time.sleep(6)
            elif pause and release() <= "3.2.0" and release() != "2.9.71":
                time.sleep(min(int(pause.group(1)), 10))
            return self._send(200, '{"data":"","total":0,"disableAutocomplete":0}', "application/json")
        return self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
