#!/usr/bin/env python3
# AWStats mock for CVE-2017-1000501 (awstats.pl `config` directory traversal).
# vuln: AWStats < 7.7 opens the traversed path as its config file and emits
#       config-parser warnings echoing that path.
# patched: AWStats 7.7 strips path characters from `config`, so no traversed
#          file is opened and the path never appears in the output.
#
# CVE-2020-29600 modes (AWSTATS_MODE, selected per host via container_env):
# v77: real 7.7 Read_Config — Sanitize(), strip "..", then the rel2abs() fallback
#      opens an absolute `config` path and parses it as a config file (syntax
#      warnings naming the file + "Setup ('<file>' file, ...) may be wrong.").
# v78: 7.8 — the fallback is gone: "Couldn't open config file" for any path.
# blanket: reflector that answers every path with syntax warnings naming it.
# CVE-2006-3682: v65 — AWStats <= 6.5, the missing-config error also lists the
#      directories searched ("after searching in path ..."). Clean hosts use v78.
# CVE-2020-35176 modes: p78 — AWStats <= 7.8 also searches /etc, so a bare
#      `config=passwd` opens /etc/passwd as the config file; p79 — 7.9 dropped /etc
#      from the search list; pblanket — reflector naming /etc/<config> for any value.
# AWSTATS_OS=windows serves win.ini (shown as C:\windows\win.ini) instead of
# /etc/passwd; AWSTATS_DIR moves awstats.pl (e.g. /awstats instead of /cgi-bin).
import os, re, ssl, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("AWSTATS_MODE", "patched")
VULN_MODE = MODE == "vuln"
SCRIPT_PATHS = ("/cgi-bin/awstats.pl",)

# ── CVE-2020-29600 modes ──
NEW_MODES = ("v77", "v78", "blanket", "v65", "p78", "p79", "pblanket")
OS_WINDOWS = os.environ.get("AWSTATS_OS", "linux") == "windows"
EXTRA_DIR = os.environ.get("AWSTATS_DIR", "")
NEW_SCRIPT_PATHS = (EXTRA_DIR + "/awstats.pl",) if EXTRA_DIR else SCRIPT_PATHS
PASSWD = [
    "root:x:0:0:root:/root:/bin/bash",
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
    "bin:x:2:2:bin:/bin:/usr/sbin/nologin",
    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin",
]
WININI = ["; for 16-bit app support", "[fonts]", "[extensions]", "[mci extensions]", "[files]"]


def _sanitize(cfg):
    # awstats.pl Sanitize() then the CGI's `$SiteConfig =~ s/\.\.//g`
    cfg = re.sub(r"[^\w\-\\/.:\s]", "", cfg)
    return cfg.replace("..", "")


def _rel2abs_open(cfg):
    """Return (shown path, lines) when the 7.7 rel2abs fallback opens a file."""
    if OS_WINDOWS:
        norm = re.sub(r"[\\/]+", "/", cfg).lower()
        if norm in ("/windows/win.ini", "c:/windows/win.ini"):
            return "C:\\windows\\win.ini", WININI
        return None
    if cfg.startswith("/") and re.sub(r"/+", "/", cfg) == "/etc/passwd":
        return "/etc/passwd", PASSWD
    return None


def _v65_reply(cfg):
    searched = "C:\\awstats\\wwwroot\\cgi-bin" if OS_WINDOWS else "/etc/awstats,/usr/local/etc/awstats,/etc"
    out = (
        f'Error: Couldn\'t open config file "awstats.{cfg}.conf" nor "awstats.conf" '
        f'after searching in path "{searched}": No such file or directory<br />\n'
        "Check config file, permissions and AWStats documentation (in 'docs' directory).\n"
    )
    return _page(out).replace("{v}", "6.5 (build 1.857)").replace("{c}", cfg)


def _page(inner):
    return (
        '<html><head><meta name="generator" content="AWStats {v} from config file '
        'awstats.{c}.conf (http://www.awstats.org)" />\n</head>\n<body>\n' + inner
        + "</body></html>\n"
    )


def _parsed_reply(version, shown, lines):
    out = ""
    for i, line in enumerate(lines, 1):
        if "=" not in line:
            out += f"Warning: Syntax error line {i} in file '{shown}'. Config line is ignored.<br />\n"
    out += (
        '<br /><span style="color: #880000">\nError: LogFile parameter is not defined in '
        "config/domain file\n</span><br />\n"
        f"<br /><b>Setup ('{shown}' file, web server or permissions) may be wrong.</b><br />\n"
        "Check config file, permissions and AWStats documentation (in 'docs' directory).\n"
    )
    return _page(out).replace("{v}", version).replace("{c}", shown)


def _not_found_reply(version, cfg):
    out = (
        '<br /><span style="color: #880000">\n'
        f'Error: Couldn\'t open config file "awstats.{cfg}.conf" nor "awstats.conf". \n'
        "\t\tPlease read the documentation for directories where the configuration file "
        "should be located.\n</span><br />\n<br />\n"
        "- <b>Did you use the correct URL ?</b><br />\n"
        "Example: http://localhost/awstats/awstats.pl?config=mysite<br />\n"
        "Example: http://127.0.0.1/cgi-bin/awstats.pl?config=mysite<br />\n"
        f"- <b>Did you create your config file 'awstats.{cfg}.conf' ?</b><br />\n"
        'If not, you can run "awstats_configure.pl"\nfrom command line, or create it manually.<br />\n'
        "<br />\nCheck config file, permissions and AWStats documentation (in 'docs' directory).\n"
    )
    return _page(out).replace("{v}", version).replace("{c}", cfg)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _do_new_modes(self):
        parts = urlsplit(self.path)
        if parts.path not in NEW_SCRIPT_PATHS:
            self._send(404, "Not found", "text/plain")
            return
        cfg = _sanitize(parse_qs(parts.query).get("config", [""])[0])
        if MODE == "blanket":
            if cfg:
                self._send(200, _parsed_reply("7.7 (build 20180105)", cfg, PASSWD))
            else:
                self._send(200, _not_found_reply("7.7 (build 20180105)", cfg))
            return
        if MODE == "v65":
            self._send(200, _v65_reply(cfg))
            return
        if MODE == "pblanket":
            self._send(200, _parsed_reply("7.8 (build 20200416)", "/etc/" + cfg, PASSWD))
            return
        if MODE in ("p78", "p79"):
            version = "7.8 (build 20200416)" if MODE == "p78" else "7.9 (build 20220423)"
            if MODE == "p78" and cfg == "passwd":
                self._send(200, _parsed_reply(version, "/etc/passwd", PASSWD))
            else:
                self._send(200, _not_found_reply(version, cfg))
            return
        version = "7.7 (build 20180105)" if MODE == "v77" else "7.8 (build 20200416)"
        opened = _rel2abs_open(cfg) if MODE == "v77" else None
        if opened:
            self._send(200, _parsed_reply(version, *opened))
        else:
            self._send(200, _not_found_reply(version, cfg))

    def do_GET(self):
        if MODE in NEW_MODES:
            self._do_new_modes()
            return
        # Raw request path — no normalisation of ../ sequences.
        parts = urlsplit(self.path)
        if parts.path not in SCRIPT_PATHS:
            self._send(404, "Not found", "text/plain")
            return
        config = parse_qs(parts.query).get("config", [""])[0]
        if VULN_MODE and "/" in config:
            body = (
                '<html><head><meta name="generator" content="AWStats 7.6 (build 20161204)">'
                "</head><body>\n"
                f"Warning: Syntax error line 1 in file '{config}'. Config line is ignored.<br>\n"
                f"Warning: Syntax error line 2 in file '{config}'. Config line is ignored.<br>\n"
                f"Error: Setup ('{config}' file, web server or permissions) may be wrong.<br>\n"
                "Check config file, permissions and AWStats documentation (in 'docs' directory).\n"
                "</body></html>\n"
            )
            self._send(200, body)
            return
        safe = re.sub(r"[^-\w.@]", "", config)
        body = (
            '<html><head><meta name="generator" content="AWStats 7.7 (build 20180105)">'
            "</head><body>\n"
            f'Error: Couldn\'t open config file "awstats.{safe}.conf" nor "awstats.conf" '
            "after searching in path \"/etc/awstats,/usr/local/etc/awstats,/etc\": No such file or directory<br>\n"
            "Check config file, permissions and AWStats documentation (in 'docs' directory).\n"
            "</body></html>\n"
        )
        self._send(200, body)

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
