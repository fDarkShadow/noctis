#!/usr/bin/env python3
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

# vuln: affected releases; patched: later releases, admin routes and actions refused; subdir: vuln under /blog;
# plain: affected readmes only (no REST routes, AJAX actions or ticket pages); other: other products' readmes;
# catchall: every request answered with the success replies, whatever the route or nonce.
MODE = os.environ.get("LOT6287_MODE", "patched")
FIXED = MODE == "patched"
PLUGINS = "/wp-content/plugins/"
NONCE = "a1b2c3d4e5"
README = {
    "learnpress": ("LearnPress – WordPress LMS Plugin to Create and Sell Online Courses", "4.2.9.2", "4.2.9.4"),
    "simply-schedule-appointments": (
        "Appointment Booking Calendar — Simply Schedule Appointments Booking Plugin", "1.6.9.4", "1.6.9.6"),
    "aruba-hispeed-cache": ("Aruba HiSpeed Cache", "3.0.1", "3.0.3"),
    "aio-time-clock-lite": ("All in One Time Clock Lite - Tracking Employee Time Has Never Been Easier", "2.0.3", "2.0.4"),
    "awesome-support": ("Awesome Support - WordPress HelpDesk & Support Plugin", "6.3.6", "6.3.7"),
}
TABLES = {"status": "success", "message": "", "data": {"tables": {"wp_learnpress_user_items": ["user_id"]},
                                                     "table": "wp_learnpress_user_items"}}
SHIFTS = {"response": "success", "message": "", "employee": 0, "clock_action": "check_shifts",
          "is_clocked_in": False, "open_shift_id": None}
FORM = ('<form method="post" class="wpas-form"><input type="hidden" name="wpas-do" value="register">'
        '<input type="hidden" id="wpas-do-nonce-register" name="wpas-do-nonce" value="%s" /></form>' % NONCE)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, data):
        self._send(code, json.dumps(data, separators=(",", ":")), "application/json; charset=UTF-8")

    def _route(self):
        url = urlsplit(self.path)
        if MODE == "subdir":
            if not url.path.startswith("/blog/"):
                return None, {}
            return url.path[len("/blog"):], parse_qs(url.query)
        return url.path, parse_qs(url.query)

    def _action_redirect(self, user):
        location = "http://mock.invalid/wp-admin/user-edit.php?user_id=%s&wpas-mr-message=failed" % user
        self._send(200, "<html><body>Home</body></html>", headers=[("Location", location)])

    def _home(self):
        script = ""
        if MODE in ("vuln", "subdir", "catchall"):
            script = ('<script src="/wp-content/plugins/aio-time-clock-lite/js/time-clock-lite.js?ver=2.0.3"></script>'
                      '<script>var timeClockAjax = {"Nonce":"%s","ajaxurl":"%s\\/wp-admin\\/admin-ajax.php"};</script>'
                      % (NONCE, "\\/blog" if MODE == "subdir" else ""))
        self._send(200, "<html><head>%s</head><body>Home</body></html>" % script)

    def do_GET(self):
        path, query = self._route()
        if path is None:
            return self._send(404, "Not found")
        parts = path[len(PLUGINS):].split("/") if path.startswith(PLUGINS) else []
        if len(parts) == 2 and parts[1] == "readme.txt":
            if MODE == "other":
                return self._send(200, "=== Another Plugin ===\nContributors: someone\nStable tag: 1.0\n", "text/plain")
            if MODE != "catchall" and parts[0] in README:
                name, affected, later = README[parts[0]]
                text = "=== %s ===\nContributors: someone\nStable tag: %s\n" % (name, later if FIXED else affected)
                return self._send(200, text, "text/plain; charset=UTF-8")
        if "wpas-do" in query:
            user = query.get("user_id", [""])[0]
            valid = query.get("wpas-do-nonce") == [NONCE]
            if MODE == "catchall" or (MODE in ("vuln", "subdir") and valid):
                return self._action_redirect(user)
            return self._home()
        if query.get("rest_route") == ["/wp/v2/pages"] and MODE in ("vuln", "patched", "subdir", "catchall"):
            return self._json(200, [{"content": {"rendered": FORM}}])
        if MODE == "catchall" or path == "/":
            return self._home()
        return self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        path, _ = self._route()
        if path is None:
            return self._send(404, "Not found")
        if path == "/wp-admin/admin-ajax.php":
            if MODE == "catchall":
                return self._json(200, SHIFTS)
            if MODE in ("vuln", "subdir") and parse_qs(body).get("action") == ["aio_time_clock_lite_js"]:
                if parse_qs(body).get("nonce") == [NONCE]:
                    return self._json(200, SHIFTS)
                return self._json(200, {"response": "failed", "message": "Not authorized to perform this action"})
            return self._send(400, "0")
        if MODE == "catchall":
            return self._json(200, TABLES)
        if path == "/wp-json/lp/v1/admin/tools/list-tables-indexs":
            if MODE in ("vuln", "subdir"):
                return self._json(200, TABLES)
            if MODE == "patched":
                return self._json(401, {"code": "rest_forbidden", "message": "Sorry, you are not allowed to do that.",
                                        "data": {"status": 401}})
        return self._json(404, {"code": "rest_no_route", "data": {"status": 404}})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
