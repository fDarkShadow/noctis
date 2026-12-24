#!/usr/bin/env python3
"""WordPress replies for the Atarim, AYS ChatBot, Passster, UM Widgets and MasterStudy LMS Pro tests.

WPEXPO_MODE is "<state>-<plugin>". States: vuln, patched, other (another plugin at the same paths),
catchall (every path answers the same page), blocked (REST and admin-ajax refused, old readme),
inactive (files present, plugin disabled), plain (no pretty permalinks), nokey (no API key stored),
assets (no readme, version only in asset URLs).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PLUGINS = {
    "at": ("atarim-visual-collaboration", "Visual Website Collaboration - Atarim", "readme.txt", "4.2.1", "4.2.2"),
    "ay": ("ays-chatgpt-assistant", "AI ChatBot with ChatGPT and Content Generator by AYS", "README.txt", "2.6.6", "2.6.7"),
    "pa": ("content-protector", "Passster - Password Protect Pages and Content", "readme.txt", "4.2.19", "4.2.20"),
    "um": ("ultimate-member-widgets-for-elementor", "Ultimate Member Widgets for Elementor", "readme.txt", "2.3", "2.4"),
    "ms": ("masterstudy-lms-learning-management-system-pro", "MasterStudy LMS Pro", "readme.txt", "4.7.15", "4.7.16"),
}

STATE, KEY = os.environ.get("WPEXPO_MODE", "patched-at").split("-", 1)
SLUG, TITLE, README, OLD, NEW = PLUGINS[KEY]
VERSION = NEW if STATE == "patched" else OLD


def api(route):
    """Reply of the plugin's REST route or admin-ajax handler: (status, body) or None."""
    fixed = STATE == "patched"
    if KEY == "at" and route == "/atarim/v1/db/vc":
        if STATE == "inactive":
            return 404, '{"code":"rest_no_route","message":"No route was found","data":{"status":404}}'
        if fixed:
            return 401, '{"code":"rest_forbidden","message":"Authentication required.","data":{"status":401}}'
        return 200, ('{"wpf_site_id":"mock-site-id","wpf_license":false,"url":"http:\\/\\/mock",'
                     '"task_types":["general","email","page"],"sort":["task_title","created_at"],'
                     '"sort_by":"asc","notify_user":"[]","wpf_user_plan":false}')
    if KEY == "ay" and route == "ajax":
        if STATE == "inactive":
            return 400, "0"
        if fixed:
            return 200, '{"success":false,"data":{"message":"Request failed","error":[]}}'
        if STATE == "nokey":
            return 200, '{"success":false,"data":{"message":"API key not found"}}'
        return 200, '{"success":true,"data":{"api_key":"sk-mock-not-a-real-key"}}'
    if KEY == "pa" and route in ("/wp/v2/posts", "/wp/v2/pages"):
        if fixed or STATE == "inactive":
            return 200, '[{"meta":[]}]'
        return 200, '[{"meta":{"passster_protection_type":"password"}}]'
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, status, body, ct="application/json"):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if STATE == "catchall":
            return self.send(200, "<html><body>Welcome. API key not found. passster_protection_type wpf_site_id</body></html>", "text/html")
        if STATE == "other":
            if url.path.endswith("readme.txt") or url.path.endswith("README.txt"):
                return self.send(200, "=== Some Other Plugin ===\nStable tag: 1.0.0\n", "text/plain")
            return self.send(404, "Not found", "text/plain")
        route = None
        if url.path == "/wp-admin/admin-ajax.php" and query.get("function") == ["get_chatgpt_api_key"]:
            route = "ajax"
        elif url.path == "/" and "rest_route" in query:
            route = query["rest_route"][0]
        elif url.path.startswith("/wp-json/") and STATE != "plain":
            route = url.path[len("/wp-json"):]
        if route is not None:
            if STATE == "blocked":
                return self.send(403, "Forbidden", "text/plain")
            reply = api(route)
            if reply:
                return self.send(*reply)
        if url.path == f"/wp-content/plugins/{SLUG}/{README}" and STATE != "assets":
            return self.send(200, f"=== {TITLE} ===\nContributors: vendor\nStable tag: {VERSION}\n", "text/plain")
        if url.path == "/" and STATE == "assets":
            return self.send(200, f'<html><script src="/wp-content/plugins/{SLUG}/assets/js/course.js?ver={VERSION}"></script></html>', "text/html")
        self.send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
