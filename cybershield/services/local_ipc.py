"""Authenticated loopback IPC (127.0.0.1) separating background agent from PySide6 GUI."""

from __future__ import annotations

import json
import socket
import threading
import time
import uuid
from typing import Any, Callable, Optional

from cybershield.security.authentication import constant_time_equal


class LocalIPCServer:
    """Lightweight JSON-over-TCP loopback IPC server with bearer token + optional replay protection."""

    def __init__(
        self,
        host: str,
        port: int,
        token: str,
        handler: Callable[[dict[str, Any]], dict[str, Any]],
        max_clock_skew_sec: float = 60.0,
    ) -> None:
        if host not in ("127.0.0.1", "::1", "localhost"):
            raise ValueError("Local IPC server must bind only to loopback interface.")
        self.host = host
        self.port = port
        self._token = token
        self._handler = handler
        self._max_skew = max_clock_skew_sec
        self._seen_nonces: dict[str, float] = {}
        self._nonce_lock = threading.Lock()
        self._sock: Optional[socket.socket] = None
        self._running = False
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.host, self.port))
        self.port = self._sock.getsockname()[1]
        self._sock.listen(8)
        self._sock.settimeout(0.5)
        self._running = True
        self._thread = threading.Thread(target=self._serve, daemon=True, name="cybershield-ipc")
        self._thread.start()

    def stop(self) -> None:
        self._running = False
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def _serve(self) -> None:
        while self._running and self._sock is not None:
            try:
                conn, _addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(5.0)
                try:
                    raw = conn.recv(65536).decode("utf-8")
                    msg = json.loads(raw)
                    provided = str(msg.get("token", ""))
                    if not constant_time_equal(provided, self._token):
                        resp = {"ok": False, "error": "unauthorized"}
                    elif not self._check_replay(msg):
                        resp = {"ok": False, "error": "replay_or_expired_request"}
                    else:
                        resp = self._handler(msg)
                except Exception as exc:
                    resp = {"ok": False, "error": str(exc)}
                try:
                    conn.sendall(json.dumps(resp).encode("utf-8"))
                except OSError:
                    pass


    def _check_replay(self, msg: dict[str, Any]) -> bool:
        ts = msg.get("ts")
        nonce = msg.get("nonce")
        if ts is None and nonce is None:
            return True  # backward-compatible for legacy callers without nonce
        now = time.time()
        try:
            if ts is not None and abs(now - float(ts)) > self._max_skew:
                return False
        except (TypeError, ValueError):
            return False
        if nonce is not None:
            n_str = str(nonce)
            with self._nonce_lock:
                # Prune expired nonces
                self._seen_nonces = {k: v for k, v in self._seen_nonces.items() if now - v <= self._max_skew * 2}
                if n_str in self._seen_nonces:
                    return False
                self._seen_nonces[n_str] = now
        return True


def send_ipc_command(host: str, port: int, token: str, command: str, payload: Optional[dict[str, Any]] = None, timeout: float = 5.0) -> dict[str, Any]:
    with socket.create_connection((host, port), timeout=timeout) as sock:
        req = {
            "token": token,
            "command": command,
            "payload": payload or {},
            "ts": time.time(),
            "nonce": str(uuid.uuid4()),
        }
        sock.sendall(json.dumps(req).encode("utf-8"))
        data = sock.recv(65536).decode("utf-8")
        return json.loads(data)
