#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
github-gateway — 固定出口 + token 注入的 GitHub 专用网关

单端口同时提供两种能力：
  1) HTTP CONNECT 正向代理   —— 给 git / gh / curl / 浏览器用，只放行 GitHub 域
  2) /__gh/<account>/<path>  —— API 网关，服务端注入 PAT，客户端不需要拿到 token

零第三方依赖，python3 标准库。
"""
import base64
import hmac
import json
import os
import select
import socket
import ssl
import sys
import threading
import time
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, urlunsplit

BASE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(BASE)                       # work/github-gateway
CONF_PATH = os.path.join(ROOT, "config.json")
ACC_PATH = os.path.join(ROOT, "accounts.json")
LOG_PATH = os.path.join(ROOT, "out", "access.log")

CONF = json.load(open(CONF_PATH, encoding="utf-8"))
ACCOUNTS = json.load(open(ACC_PATH, encoding="utf-8")) if os.path.exists(ACC_PATH) else {}

ACC_LOCK = threading.Lock()
ACC_CACHE = [ACCOUNTS]
ACC_MTIME = [0.0]


def get_account(name):
    """accounts.json 改动后自动热加载，不用重启网关。"""
    try:
        m = os.path.getmtime(ACC_PATH)
    except OSError:
        m = 0.0
    with ACC_LOCK:
        if m != ACC_MTIME[0]:
            try:
                ACC_CACHE[0] = json.load(open(ACC_PATH, encoding="utf-8"))
                ACC_MTIME[0] = m
            except Exception:
                pass
        return ACC_CACHE[0].get(name)

LISTEN = CONF.get("listen", "0.0.0.0")
PORT = int(CONF.get("port", 8787))
KEY = CONF["key"]
ALLOW_SUFFIX = [s.lower() for s in CONF.get("allow_suffix", ["github.com"])]
ALLOW_PORTS = set(int(x) for x in CONF.get("allow_ports", [443, 80]))
MAX_BODY = int(CONF.get("max_body_bytes", 128 * 1024 * 1024))
MAX_RESP = int(CONF.get("max_response_bytes", 256 * 1024 * 1024))
MAX_CONN = int(CONF.get("max_connections", 200))
REQ_TIMEOUT = int(CONF.get("request_timeout", 30))
RATE = float(CONF.get("rate", 10))
BURST = float(CONF.get("burst", 30))
IDLE = int(CONF.get("idle_timeout", 300))
LOG_MAX = int(CONF.get("log_max_bytes", 10 * 1024 * 1024))

LOG_LOCK = threading.Lock()
VERBOSE = os.environ.get("GW_VERBOSE", "0") == "1"


class Bucket:
    def __init__(self, rate, burst):
        self.rate, self.burst = rate, burst
        self.tokens, self.ts = burst, time.time()
        self.lock = threading.Lock()

    def take(self):
        with self.lock:
            now = time.time()
            self.tokens = min(self.burst, self.tokens + (now - self.ts) * self.rate)
            self.ts = now
            if self.tokens >= 1:
                self.tokens -= 1
                return True
            return False


BUCKET = Bucket(RATE, BURST)


def log(rec):
    rec["ts"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    line = json.dumps(rec, ensure_ascii=False)
    with LOG_LOCK:
        try:
            if os.path.exists(LOG_PATH) and os.path.getsize(LOG_PATH) > LOG_MAX:
                os.replace(LOG_PATH, LOG_PATH + ".1")
        except OSError:
            pass
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    if VERBOSE:
        print(line, flush=True)


def allowed(host):
    h = (host or "").strip().lower().rstrip(".")
    if not h or h.startswith(".") or ".." in h:
        return False
    labels = h.split(".")
    if not all(labels):
        return False
    return any(h == s or h.endswith("." + s) for s in ALLOW_SUFFIX)


def relay(a, b):
    """双向转发直到两端都关闭。"""
    socks = [a, b]
    try:
        while socks:
            r, _, x = select.select(socks, [], socks, IDLE)
            if x or not r:
                break
            for s in list(r):
                try:
                    data = s.recv(65536)
                except Exception:
                    data = b""
                if not data:
                    try:
                        socks.remove(s)
                    except ValueError:
                        pass
                    peer = b if s is a else a
                    try:
                        peer.shutdown(socket.SHUT_WR)
                    except Exception:
                        pass
                    continue
                peer = b if s is a else a
                try:
                    peer.sendall(data)
                except Exception:
                    return
    finally:
        for s in (a, b):
            try:
                s.close()
            except Exception:
                pass


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "gh-gateway/1.1"
    timeout = REQ_TIMEOUT

    # ---------- 基础 ----------
    def log_message(self, fmt, *args):
        pass  # 用结构化日志替代默认 stderr

    def _auth_ok(self):
        k = self.headers.get("X-GW-Key")
        if k is not None:
            try:
                return hmac.compare_digest(k.encode("utf-8", "replace"), KEY.encode("utf-8"))
            except Exception:
                return False
        raw = self.headers.get("Proxy-Authorization") or ""
        if raw.lower().startswith("basic "):
            try:
                dec = base64.b64decode(raw[6:]).decode("utf-8", "replace")
            except Exception:
                return False
            _, _, pw = dec.partition(":")
            try:
                return hmac.compare_digest(pw.encode("utf-8", "replace"), KEY.encode("utf-8"))
            except Exception:
                return False
        return False

    def _deny_proxy(self):
        body = b"proxy auth required\n"
        self.send_response(407)
        self.send_header("Proxy-Authenticate", 'Basic realm="github-gateway"')
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _gw_key(self):
        """API 网关鉴权：X-GW-Key 或 Authorization: Bearer <key> 或 basic。"""
        if self._auth_ok():
            return True
        a = self.headers.get("Authorization", "")
        if a.startswith("Bearer "):
            try:
                return hmac.compare_digest(a[7:].strip().encode("utf-8", "replace"), KEY.encode("utf-8"))
            except Exception:
                return False
        return False

    # ---------- 入口 ----------
    def do_CONNECT(self):
        host, _, port = self.path.partition(":")
        host = host.strip("[]").strip()
        try:
            port = int(port or 443)
        except ValueError:
            self.send_error(400, "bad port")
            return
        if port not in ALLOW_PORTS:
            self.send_error(403, "port not allowed")
            log({"kind": "connect", "host": host, "port": port, "status": 403, "err": "port"})
            return
        if not allowed(host):
            self.send_error(403, "host not in allowlist")
            log({"kind": "connect", "host": host, "status": 403})
            return
        if not self._auth_ok():
            self._deny_proxy()
            log({"kind": "connect", "host": host, "status": 407})
            return
        t0 = time.time()
        try:
            remote = socket.create_connection((host, port), timeout=15)
        except Exception as e:
            self.send_error(502, "upstream fail: %s" % e)
            log({"kind": "connect", "host": host, "status": 502, "err": str(e)})
            return
        self.send_response(200, "Connection Established")
        self.end_headers()
        try:
            self.wfile.flush()
        except Exception:
            pass
        self.close_connection = True
        log({"kind": "connect", "host": host, "port": port, "status": 200})
        try:
            # 隧道阶段交给 relay 的 IDLE 控制；清掉请求阶段的短超时，避免慢速/空闲传输被误断
            self.connection.settimeout(None)
            remote.settimeout(None)
        except Exception:
            pass
        try:
            relay(self.connection, remote)
        finally:
            pass

    def _dispatch(self):
        if self.path.startswith("/__gh/"):
            return self._gw_api()
        u = urlsplit(self.path)
        if u.scheme in ("http", "https"):
            return self._forward_http(u)
        self.send_error(400, "bad request target")

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _dispatch

    # ---------- 普通 HTTP 转发（非 CONNECT） ----------
    def _forward_http(self, u):
        if not allowed(u.hostname):
            self.send_error(403, "host not in allowlist")
            return
        try:
            uport = int(u.port or (443 if u.scheme == "https" else 80))
        except (TypeError, ValueError):
            self.send_error(400, "bad port")
            return
        if uport not in ALLOW_PORTS:
            self.send_error(403, "port not allowed")
            return
        if not self._auth_ok():
            self._deny_proxy()
            return
        if not BUCKET.take():
            self.send_error(429, "gateway rate limit")
            return
        body = self._read_body()
        if body is None:
            return
        cls = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
        conn = cls(u.hostname, u.port, timeout=30)
        path = urlunsplit(("", "", u.path or "/", u.query, ""))
        headers = {k: v for k, v in self.headers.items()
                   if k.lower() not in ("proxy-authorization", "proxy-connection", "connection", "host")}
        headers["Host"] = u.hostname
        t0 = time.time()
        try:
            conn.request(self.command, path, body=body, headers=headers)
            resp = conn.getresponse()
            data = resp.read(MAX_RESP + 1)
        except Exception as e:
            self.send_error(502, "upstream: %s" % e)
            log({"kind": "http", "host": u.hostname, "path": u.path, "status": 502, "err": str(e)})
            return
        finally:
            conn.close()
        if len(data) > MAX_RESP:
            self.send_error(502, "response too large")
            log({"kind": "http", "host": u.hostname, "path": u.path, "status": 502, "err": "resp too large"})
            return
        self.send_response(resp.status)
        for k, v in resp.getheaders():
            if k.lower() in ("transfer-encoding", "connection", "content-length"):
                continue
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)
        log({"kind": "http", "host": u.hostname, "path": u.path,
             "status": resp.status, "bytes": len(data), "ms": int((time.time() - t0) * 1000)})

    def _read_body(self):
        n = self.headers.get("Content-Length")
        if n:
            try:
                n = int(n)
            except ValueError:
                self.send_error(400, "bad content-length")
                return None
            if n < 0 or n > MAX_BODY:
                self.send_error(413, "body too large")
                return None
            try:
                return self.rfile.read(n)
            except Exception:
                return b""
        if (self.headers.get("Transfer-Encoding") or "").lower() == "chunked":
            out = []
            total = 0
            while True:
                line = self.rfile.readline().strip()
                if not line:
                    continue
                try:
                    size = int(line.split(b";")[0], 16)
                except ValueError:
                    self.send_error(400, "bad chunk")
                    return None
                if size == 0:
                    self.rfile.readline()
                    break
                total += size
                if total > MAX_BODY:
                    self.send_error(413, "body too large")
                    return None
                out.append(self.rfile.read(size))
                self.rfile.read(2)
            return b"".join(out)
        return b""

    # ---------- API 网关 /__gh/<account>/<path> ----------
    def _gw_ping(self):
        """出口自检：返回网关真实出口 IP。"""
        import http.client as _h
        ip = ""
        try:
            c = _h.HTTPSConnection("api.ipify.org", 443, timeout=10)
            c.request("GET", "/")
            ip = c.getresponse().read().decode().strip()
            c.close()
        except Exception as e:
            ip = "err: %s" % e
        body = json.dumps({"egress": ip, "listen": LISTEN, "port": PORT}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _gw_status(self):
        accs = {}
        try:
            d = json.load(open(ACC_PATH, encoding="utf-8"))
            for k, v in d.items():
                accs[k] = {"user": v.get("user", ""), "has_token": bool(v.get("token"))}
        except Exception as e:
            accs = {"error": str(e)}
        body = json.dumps({
            "ok": True,
            "egress_ip": CONF.get("egress_ip", ""),
            "accounts": accs,
            "rate": RATE,
            "allow_suffix": ALLOW_SUFFIX,
        }, ensure_ascii=False).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _gw_api(self):
        if not self._gw_key():
            body = b'{"message":"gateway key required"}'
            self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        parts = self.path.split("/", 3)  # ['', '__gh', account, rest]
        if len(parts) < 3:
            return self.send_error(400, "use /__gh/<account>/<api-path>")
        acct = parts[2]
        rest = parts[3] if len(parts) > 3 else ""
        if acct == "_status":
            return self._gw_status()
        if acct == "_ping":
            return self._gw_ping()
        if acct.startswith("_"):
            return self.send_error(404, "unknown gateway endpoint")
        if not rest:
            return self.send_error(400, "use /__gh/<account>/<api-path>")
        acc = get_account(acct)
        if not acc:
            body = json.dumps({"message": "unknown account %r" % acct}).encode()
            self.send_response(404)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            log({"kind": "api", "acct": acct, "status": 404, "err": "unknown account"})
            return
        token = acc.get("token") or ""
        if not token:
            body = json.dumps({"message": "no token for account %r" % acct}).encode()
            self.send_response(500)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if not BUCKET.take():
            self.send_error(429, "gateway rate limit")
            return
        body = self._read_body()
        if body is None:
            return
        headers = {
            "Authorization": "Bearer " + token,
            "Accept": self.headers.get("Accept", "application/vnd.github+json"),
            "User-Agent": self.headers.get("User-Agent", "gh-gateway/1.0"),
            "X-GitHub-Api-Version": self.headers.get("X-GitHub-Api-Version", "2022-11-28"),
        }
        ct = self.headers.get("Content-Type")
        if ct:
            headers["Content-Type"] = ct
        t0 = time.time()
        conn = http.client.HTTPSConnection("api.github.com", 443, timeout=60)
        try:
            conn.request(self.command, "/" + rest, body=body or None, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
        except Exception as e:
            self.send_error(502, "github: %s" % e)
            log({"kind": "api", "acct": acct, "path": rest, "status": 502, "err": str(e)})
            return
        finally:
            conn.close()
        self.send_response(resp.status)
        for k, v in resp.getheaders():
            if k.lower() in ("transfer-encoding", "connection", "content-length"):
                continue
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)
        log({"kind": "api", "acct": acct, "method": self.command, "path": rest,
             "status": resp.status, "bytes": len(data), "ms": int((time.time() - t0) * 1000),
             "quota": resp.getheader("x-ratelimit-remaining")})


class Srv(ThreadingHTTPServer):
    """限并发的 HTTP server：连接数封顶，超出的直接关，防止 slowloris 打满线程。"""
    daemon_threads = True
    request_queue_size = 64

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self._sem = threading.BoundedSemaphore(MAX_CONN)

    def process_request(self, request, client_address):
        if not self._sem.acquire(blocking=False):
            try:
                request.close()
            except Exception:
                pass
            log({"kind": "drop", "reason": "max_connections", "limit": MAX_CONN})
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._sem.release()
            raise

    def shutdown_request(self, request):
        try:
            super().shutdown_request(request)
        finally:
            self._sem.release()


def main():
    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
    srv = Srv((LISTEN, PORT), Handler)
    try:
        os.chmod(LOG_PATH, 0o600)
    except OSError:
        pass
    print("github-gateway listening on %s:%d (allow=%s ports=%s)"
          % (LISTEN, PORT, ",".join(ALLOW_SUFFIX), sorted(ALLOW_PORTS)), flush=True)
    log({"kind": "start", "listen": LISTEN, "port": PORT,
         "allow_ports": sorted(ALLOW_PORTS), "max_conn": MAX_CONN, "timeout": REQ_TIMEOUT})
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
