#!/usr/bin/env python3
# Mock for the AjaXplorer / Pydio Zoho editor agent, plugins/editor.zoho/agent/save_zoho.php
# (CVE-2013-6226 directory traversal read+delete, CVE-2013-6227 unrestricted upload).
#
# The script is emulated over a small in-memory filesystem rooted at /var/www/html<DIR>,
# resolved component by component like the OS does (an intermediate component that does
# not exist as a directory fails the operation; ".." above "/" stays at "/").
#
#   AJAXPLORER_MODE
#     vuln     : <= 5.0.3 code —
#                  no ajxp_action + id + format → move_uploaded_file($_FILES["content"],
#                      "files/" . str_replace(["..","/"], "", id) . "." . format)
#                  ajxp_action=get_file&name=X → if file_exists("files/".X):
#                      readfile + unlink (unlink of a /proc file fails, like on Linux)
#     patched  : 5.0.4 code — format must be in the office whitelist, get_file needs
#                key=z-agent-key, both paths go through securePath() (drops "." / "..").
#                (The 5.0.4 get_file passes an undefined $path to securePath, so it only
#                ever looks at "files/"; emulated as-is.)
#     blanket  : a catch-all responder — 200 for every path, echoes the query and a
#                canned "Linux version" line, never computes anything.
#   AJAXPLORER_DIR       install prefix ("" = web root, e.g. "/ajaxplorer")
#   AJAXPLORER_WRITABLE  comma list among files,agent,public (default: all three) —
#                        directories the web server user may write to
#   AJAXPLORER_PHP       exec (default) | raw — raw serves stored .php files as text
#                        (PHP not enabled for that directory)
#
# Web-served locations: <DIR>/plugins/editor.zoho/agent/<f> and <DIR>/data/public/<f>.
# agent/files/ is denied (its .htaccess holds "deny from all") → 403.
# A stored .php file is "run" on GET: the mock evaluates the one statement shape the
# feed uploads (echo 'X'.(A+B).'Y'; @unlink(__FILE__);) and deletes the file like PHP.
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote
from mocklib import serve

MODE = os.environ.get("AJAXPLORER_MODE", "patched")
DIR = os.environ.get("AJAXPLORER_DIR", "").rstrip("/")
WRITABLE = set(filter(None, os.environ.get("AJAXPLORER_WRITABLE", "files,agent,public").split(",")))
EXEC_PHP = os.environ.get("AJAXPLORER_PHP", "exec") == "exec"

WEBROOT = "/var/www/html" + DIR
AGENT = WEBROOT + "/plugins/editor.zoho/agent"
PUBLIC = WEBROOT + "/data/public"
SCRIPT_URL = DIR + "/plugins/editor.zoho/agent/save_zoho.php"
AGENT_URL = DIR + "/plugins/editor.zoho/agent/"
PUBLIC_URL = DIR + "/data/public/"

DIRS = set()
for d in (AGENT + "/files", PUBLIC, "/proc", "/etc", "/tmp"):
    parts = d.strip("/").split("/")
    for i in range(len(parts) + 1):
        DIRS.add("/" + "/".join(parts[:i]))

WRITABLE_DIRS = {
    {"files": AGENT + "/files", "agent": AGENT, "public": PUBLIC}[w] for w in WRITABLE
}

PROC_VERSION = (b"Linux version 5.10.0-28-amd64 (debian-kernel@lists.debian.org) "
                b"(gcc-10 (Debian 10.2.1-6) 10.2.1 20210110, GNU ld (GNU Binutils for "
                b"Debian) 2.35.2) #1 SMP Debian 5.10.209-2 (2024-01-31)\n")
FILES = {
    "/proc/version": PROC_VERSION,
    "/etc/hostname": b"pydio\n",
    AGENT + "/save_zoho.php": b"<?php /* save_zoho */ ?>",
    AGENT + "/files/.htaccess": b"deny from all\n",
    PUBLIC + "/index.html": b"",
}
UNDELETABLE_PREFIXES = ("/proc/",)

OFFICE_WHITELIST = "xls,xlsx,ods,sxc,csv,tsv,ppt,pps,odp,sxi,doc,docx,rtf,odt,sxw".split(",")
SECRET_KEY = "z-agent-key"

PHP_SNIPPET = re.compile(
    rb"<\?php\s+echo\s+'([A-Za-z0-9]*)'\.\((\d+)\+(\d+)\)\.'([A-Za-z0-9]*)';\s*"
    rb"(@unlink\(__FILE__\);)?\s*\?>")


def resolve(rel, cwd=AGENT):
    """Resolve a path the way the OS does: every intermediate component must be an
    existing directory. Returns the absolute path, or None when resolution fails."""
    path = rel if rel.startswith("/") else cwd + "/" + rel
    out = []
    comps = path.split("/")
    for i, c in enumerate(comps):
        last = i == len(comps) - 1
        if c in ("", "."):
            pass
        elif c == "..":
            if out:
                out.pop()
        else:
            out.append(c)
        if not last and c not in ("", ".", ".."):
            if "/" + "/".join(out) not in DIRS:
                return None
    return "/" + "/".join(out)


def secure_path(path):
    path = (path or "").replace("\x00", "")
    dirs = ["" if d in (".", "..") else d for d in path.split("/")]
    path = "/".join(dirs)
    while "//" in path:
        path = path.replace("//", "/")
    return path


def parse_multipart(ctype, body):
    fields, files = {}, {}
    m = re.search(r'boundary="?([^";]+)"?', ctype or "")
    if not m:
        return fields, files
    boundary = b"--" + m.group(1).encode()
    for part in body.split(boundary):
        head, sep, content = part.partition(b"\r\n\r\n")
        if not sep:
            continue
        if content.endswith(b"\r\n"):
            content = content[:-2]
        nm = re.search(rb'name="([^"]*)"', head)
        if not nm:
            continue
        name = nm.group(1).decode("latin-1")
        if re.search(rb'filename="', head):
            files[name] = content
        else:
            fields[name] = content.decode("latin-1")
    return fields, files


def write_file(rel, data):
    target = resolve(rel)
    if target is None or os.path.dirname(target) not in WRITABLE_DIRS:
        return False
    FILES[target] = data
    return True


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _request(self):
        path, _, query = self.path.partition("?")
        vars_ = {k: v[0] for k, v in parse_qs(query, keep_blank_values=True).items()}
        files = {}
        if self.command == "POST":
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(n) if n else b""
            ctype = self.headers.get("Content-Type", "")
            if ctype.startswith("multipart/form-data"):
                fields, files = parse_multipart(ctype, body)
                vars_.update(fields)
            else:
                vars_.update({k: v[0] for k, v in
                              parse_qs(body.decode("latin-1"), keep_blank_values=True).items()})
        return unquote(path), vars_, files

    def _save_zoho(self, v, files):
        out = b""
        if MODE == "vuln":
            if "ajxp_action" not in v and "id" in v and "format" in v:
                if "content" in files:
                    clean_id = v["id"].replace("..", "").replace("/", "")
                    write_file("files/" + clean_id + "." + v["format"], files["content"])
            elif v.get("ajxp_action") == "get_file" and "name" in v:
                target = resolve("files/" + v["name"])
                if target is not None and target in FILES:
                    out = FILES[target]
                    if not target.startswith(UNDELETABLE_PREFIXES):
                        FILES.pop(target, None)
        else:  # patched (5.0.4)
            if ("ajxp_action" not in v and "id" in v and "format" in v
                    and v["format"] in OFFICE_WHITELIST and "content" in files):
                write_file(secure_path("files/" + v["id"] + "." + v["format"]), files["content"])
            elif (v.get("ajxp_action") == "get_file" and "name" in v
                    and v.get("key") == SECRET_KEY):
                # $path = securePath($path) with $path undefined → "" → "files/" (a dir)
                pass
        self._send(200, out)

    def _serve_stored(self, abs_path):
        data = FILES.get(abs_path)
        if data is None:
            self._send(404, "<h1>Not Found</h1>")
        elif abs_path.endswith(".php") and EXEC_PHP:
            m = PHP_SNIPPET.fullmatch(data.strip())
            out = b""
            if m:
                out = m.group(1) + str(int(m.group(2)) + int(m.group(3))).encode() + m.group(4)
                if m.group(5):
                    FILES.pop(abs_path, None)
            self._send(200, out)
        else:
            self._send(200, data, "text/plain")

    def do_GET(self):
        path, v, files = self._request()
        if MODE == "blanket":
            q = self.path.partition("?")[2]
            self._send(200, "<html><body>" + unquote(q) + "\n" + PROC_VERSION.decode()
                       + "NOCTIS0END</body></html>")
            return
        if path == SCRIPT_URL:
            self._save_zoho(v, files)
        elif path.startswith(AGENT_URL + "files/"):
            self._send(403, "<h1>Forbidden</h1>")
        elif path.startswith(AGENT_URL) and "/" not in path[len(AGENT_URL):]:
            self._serve_stored(AGENT + "/" + path[len(AGENT_URL):])
        elif path.startswith(PUBLIC_URL) and "/" not in path[len(PUBLIC_URL):]:
            self._serve_stored(PUBLIC + "/" + path[len(PUBLIC_URL):])
        elif path in (DIR + "/", DIR + "/index.php"):
            self._send(200, "<html><head><title>Pydio</title></head><body></body></html>")
        else:
            self._send(404, "<h1>Not Found</h1>")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
