#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""gh_bridge.py — generic CONNECT chain bridge: client -> local proxy -> remote proxy -> target

Why: git/curl/browsers support only ONE proxy hop; there is no "proxy A -> proxy B" syntax.
This script listens as a normal HTTP proxy locally, and for each CONNECT it:
  1) opens a CONNECT to the REMOTE proxy *through* the LOCAL proxy (your fast local proxy)
  2) inside that tunnel, sends a second CONNECT to the real target, with remote-proxy auth
So the client sees one ordinary proxy, while traffic really goes local-proxy -> remote-proxy -> target.

Typical topology (fixed GitHub egress):
  git --CONNECT--> 127.0.0.1:18787 -->[local proxy 7897]--> <gateway-host>:8787 -->[gateway]--> github.com
Egress stays at the remote, but the slow leg (your ISP -> remote) is replaced by your proxy.

Usage:
  python gh_bridge.py --key <remote-proxy-key>              # foreground, 127.0.0.1:18787
  python gh_bridge.py --key <key> --check                   # test both stages, exit 0/1
  python gh_bridge.py --key <key> --daemon                  # background
  python gh_bridge.py --via 127.0.0.1:7890 --gateway 1.2.3.4:8787 --key <key>
  python gh_bridge.py --check                               # auto-detect local proxy

Client side:
  curl -x http://127.0.0.1:18787 https://api.github.com/user
  git -c http.proxy=http://127.0.0.1:18787 clone https://github.com/...
Remote-proxy credentials are injected by this script; the client needs none.

Env vars: BRIDGE_LISTEN / BRIDGE_VIA / BRIDGE_GATEWAY / BRIDGE_KEY / BRIDGE_USER / BRIDGE_TIMEOUT
"""
import argparse, base64, os, socket, sys, threading, time

try:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
except Exception:
    pass

DEFAULT_LISTEN = "127.0.0.1:18787"
DEFAULT_GATEWAY = os.environ.get("BRIDGE_GATEWAY", os.environ.get("GATEWAY", "127.0.0.1:8787"))
PROXY_CANDIDATES = ["127.0.0.1:7897", "127.0.0.1:7890", "127.0.0.1:10809",
                    "127.0.0.1:1080", "127.0.0.1:8889", "127.0.0.1:8080"]


def log(msg):
    sys.stderr.write("[%s] %s\n" % (time.strftime("%H:%M:%S"), msg))
    sys.stderr.flush()


def parse_hp(s):
    h, _, p = s.rpartition(":")
    if not h:
        raise SystemExit("expect host:port, got %r" % s)
    return h, int(p)


def read_headers(sock, limit=65536):
    buf = b""
    while b"\r\n\r\n" not in buf and len(buf) < limit:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    return buf


def first_line(buf):
    return buf.split(b"\r\n", 1)[0] if buf else b""


def is_ok(buf):
    return b" 200 " in first_line(buf)


def connect_chain(via, gateway, auth, target_host, target_port, timeout):
    """Two-stage tunnel. Returns the upstream socket already connected to target."""
    up = socket.create_connection(via, timeout=timeout)
    up.settimeout(timeout)

    up.sendall(("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n"
                % (gateway[0], gateway[1], gateway[0], gateway[1])).encode())
    r1 = read_headers(up)
    if not is_ok(r1):
        up.close()
        raise RuntimeError("stage1 refused by local proxy: %r" % first_line(r1)[:120])

    hdr = "CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n" % (target_host, target_port, target_host, target_port)
    if auth:
        hdr += "Proxy-Authorization: Basic %s\r\n" % auth
    hdr += "\r\n"
    up.sendall(hdr.encode())
    r2 = read_headers(up)
    if not is_ok(r2):
        up.close()
        raise RuntimeError("stage2 refused by remote proxy: %r" % first_line(r2)[:120])

    up.settimeout(None)
    return up


def relay(a, b):
    def pump(src, dst):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                dst.sendall(data)
        except Exception:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except Exception:
                pass
    t = threading.Thread(target=pump, args=(b, a), daemon=True)
    t.start()
    pump(a, b)
    t.join(timeout=5)


def handle(client, via, gateway, auth, timeout):
    try:
        head = read_headers(client)
        if not head:
            return
        parts = head.split(b"\r\n", 1)[0].decode("latin-1", "replace").split()
        if len(parts) < 2 or parts[0].upper() != "CONNECT":
            client.sendall(b"HTTP/1.1 501 Only CONNECT supported\r\n\r\n")
            return
        host, _, port = parts[1].rpartition(":")
        port = int(port or 443)
        up = connect_chain(via, gateway, auth, host, port, timeout)
        client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        relay(client, up)
    except Exception as e:
        log("handler error: %s" % e)
        try:
            client.sendall(b"HTTP/1.1 502 bridge-failed\r\n\r\n")
        except Exception:
            pass
    finally:
        try:
            client.close()
        except Exception:
            pass


def detect_via(gateway, timeout):
    """Find a local proxy that can reach the remote proxy (CONNECT returns 200)."""
    cands = [os.environ["BRIDGE_VIA"]] if os.environ.get("BRIDGE_VIA") else PROXY_CANDIDATES
    for c in cands:
        try:
            host, port = parse_hp(c)
            s = socket.create_connection((host, port), timeout=3)
            s.sendall(("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n"
                       % (gateway[0], gateway[1], gateway[0], gateway[1])).encode())
            r = read_headers(s)
            s.close()
            if is_ok(r):
                return (host, port)
        except Exception:
            continue
    return None


def do_check(via, gateway, auth, timeout):
    ok = True
    try:
        s = socket.create_connection(via, timeout=timeout)
        s.sendall(("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n"
                   % (gateway[0], gateway[1], gateway[0], gateway[1])).encode())
        r1 = read_headers(s)
        s.close()
        print("stage1 local-proxy %s:%d -> %s:%d : %s"
              % (via[0], via[1], gateway[0], gateway[1], first_line(r1).decode(errors="replace") or "(no response)"))
        ok = is_ok(r1)
    except Exception as e:
        print("stage1 failed: %s" % e)
        ok = False

    if ok:
        try:
            up = connect_chain(via, gateway, auth, "api.github.com", 443, timeout)
            print("stage2 %s:%d -> api.github.com:443 : OK" % (gateway[0], gateway[1]))
            up.close()
        except Exception as e:
            print("stage2 failed: %s" % e)
            ok = False

    print("RESULT: %s" % ("OK" if ok else "FAIL"))
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser(description="CONNECT chain bridge: client -> local proxy -> remote proxy -> target")
    ap.add_argument("--listen", default=os.environ.get("BRIDGE_LISTEN", DEFAULT_LISTEN))
    ap.add_argument("--via", default=os.environ.get("BRIDGE_VIA", ""), help="local proxy host:port (auto if empty)")
    ap.add_argument("--gateway", default=os.environ.get("BRIDGE_GATEWAY", DEFAULT_GATEWAY),
                    help="remote HTTP proxy host:port (must support CONNECT)")
    ap.add_argument("--key", default=os.environ.get("BRIDGE_KEY", ""), help="remote proxy password (user fixed)")
    ap.add_argument("--user", default=os.environ.get("BRIDGE_USER", "u"))
    ap.add_argument("--timeout", type=int, default=int(os.environ.get("BRIDGE_TIMEOUT", "30")))
    ap.add_argument("--check", action="store_true", help="test both stages and exit")
    ap.add_argument("--daemon", action="store_true", help="run detached")
    a = ap.parse_args()

    listen = parse_hp(a.listen)
    gateway = parse_hp(a.gateway)
    auth = base64.b64encode(("%s:%s" % (a.user, a.key)).encode()).decode() if a.key else ""

    via = parse_hp(a.via) if a.via else detect_via(gateway, a.timeout)
    if not via:
        raise SystemExit("no usable local proxy; pass --via or set BRIDGE_VIA")

    if a.check:
        raise SystemExit(do_check(via, gateway, auth, a.timeout))

    if a.daemon:
        import subprocess
        args = [sys.executable, os.path.abspath(__file__),
                "--listen", a.listen, "--via", "%s:%d" % via, "--gateway", a.gateway,
                "--timeout", str(a.timeout)]
        if a.key:
            args += ["--key", a.key]
            if a.user != "u":
                args += ["--user", a.user]
        kw = {}
        if os.name == "nt":
            kw["creationflags"] = 0x00000008 | 0x00000200   # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
        else:
            kw["start_new_session"] = True
        p = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **kw)
        print("bridge daemon pid=%d listen=%s via=%s:%d gateway=%s:%d"
              % (p.pid, a.listen, via[0], via[1], gateway[0], gateway[1]))
        return

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(listen)
    srv.listen(128)
    log("listen %s:%d  via %s:%d  gateway %s:%d  auth=%s"
        % (listen[0], listen[1], via[0], via[1], gateway[0], gateway[1], "yes" if auth else "no"))
    try:
        while True:
            c, _ = srv.accept()
            threading.Thread(target=handle, args=(c, via, gateway, auth, a.timeout), daemon=True).start()
    except KeyboardInterrupt:
        log("bye")


if __name__ == "__main__":
    main()
