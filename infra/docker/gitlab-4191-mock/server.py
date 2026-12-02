#!/usr/bin/env python3
"""GitLab GraphQL `users` query mock for CVE-2021-4191.

vuln    (GitLab <= 14.8.1): an anonymous, unfiltered `users` query returns the
        user list (global ids + usernames).
patched (GitLab >= 14.8.2): an anonymous `users` query without `usernames:`
        is refused — HTTP 200, `"users": null` + a permission error, exactly
        as app/graphql/resolvers/users_resolver.rb#authorize! does. A query
        that names usernames is still answered (by design, both modes).

GITLAB_RELATIVE_URL (default empty) mounts the app under a relative URL root
such as `/gitlab`, like omnibus `external_url 'https://host/gitlab'`.
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("GITLAB_MODE", "patched") == "vuln"
ROOT = os.environ.get("GITLAB_RELATIVE_URL", "").rstrip("/")

USERS = [
    {"id": "gid://gitlab/User/3", "username": "alice", "name": "Alice"},
    {"id": "gid://gitlab/User/2", "username": "bob", "name": "Bob"},
    {"id": "gid://gitlab/User/1", "username": "root", "name": "Administrator"},
]

DENIED = ("The resource that you are attempting to access does not exist "
          "or you don't have permission to perform this action")


def _project(user, fields):
    return {f: user[f] for f in fields if f in user}


def _users_query(query):
    """Return the GraphQL result for a `users` query, or None if not one."""
    m = re.search(r"\busers\s*(\(([^)]*)\))?\s*\{\s*nodes\s*\{([^}]*)\}", query)
    if not m:
        return None
    args = m.group(2) or ""
    fields = re.findall(r"[A-Za-z_]+", m.group(3)) or ["id"]
    first = re.search(r"first\s*:\s*(\d+)", args)
    limit = int(first.group(1)) if first else 100
    names = re.search(r"usernames\s*:\s*\[([^\]]*)\]", args)
    if names:
        wanted = re.findall(r'"([^"]+)"', names.group(1))
        nodes = [_project(u, fields) for u in USERS if u["username"] in wanted]
        return {"data": {"users": {"nodes": nodes[:limit]}}}
    if not VULN_MODE:
        return {
            "data": {"users": None},
            "errors": [{"message": DENIED,
                        "locations": [{"line": 1, "column": 7}],
                        "path": ["users"]}],
        }
    return {"data": {"users": {"nodes": [_project(u, fields) for u in USERS[:limit]]}}}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj):
        self._send(200, json.dumps(obj, separators=(",", ":")),
                   "application/json; charset=utf-8")

    def do_GET(self):
        path = self.path.split("?")[0]
        if path in (ROOT + "/users/sign_in", ROOT + "/"):
            self._send(200, "<html><head><title>Sign in · GitLab</title></head></html>",
                       "text/html; charset=utf-8")
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        path = self.path.split("?")[0]
        if path != ROOT + "/api/graphql":
            self._send(404, "Not Found")
            return
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        try:
            query = json.loads(raw).get("query", "")
        except (ValueError, AttributeError):
            self._json({"errors": [{"message": "Unexpected end of document"}]})
            return
        result = _users_query(query)
        if result is None:
            self._json({"errors": [{"message": "Field must have selections"}]})
        else:
            self._json(result)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
