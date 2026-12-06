#!/usr/bin/env python3
"""SSH mock for CVE-2024-6387 (regreSSHion).

Completes a real SSH handshake (paramiko) and announces the identification
string from REGRESSHION_BANNER, so one image covers every upstream / Debian /
Ubuntu / vendor version form the feed has to tell apart, e.g.
  SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13      (noble, vulnerable)
  SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.3    (noble, fixed backport)
  SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3      (bookworm, fixed backport)
  SSH-2.0-OpenSSH_9.8p1                       (upstream fixed)
Authentication always fails; only the version exchange matters.
"""
import os
import socket
import threading

import paramiko

BANNER = os.environ.get("REGRESSHION_BANNER", "SSH-2.0-OpenSSH_9.8p1")
PORT = int(os.environ.get("PORT", "22"))
HOST_KEY = None


class Server(paramiko.ServerInterface):
    def get_allowed_auths(self, username):
        return "publickey,password"

    def check_auth_password(self, username, password):
        return paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):
        return paramiko.AUTH_FAILED


def handle(conn):
    transport = paramiko.Transport(conn)
    transport.local_version = BANNER
    transport.add_server_key(HOST_KEY)
    try:
        transport.start_server(server=Server())
        transport.accept(15)
    except Exception:
        pass
    finally:
        try:
            transport.close()
        except Exception:
            pass


if __name__ == "__main__":
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    HOST_KEY = paramiko.RSAKey.generate(2048)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()
