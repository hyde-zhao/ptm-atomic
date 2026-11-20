"""_telnet_compat 单测（2026-11-16，Python 3.13+ telnetlib 移除的兼容层）。"""

from __future__ import annotations

import socket
import threading

import pytest

from atomic_ops.runner import _telnet_compat as tc


def test_strip_iac_negotiation_and_literal() -> None:
    reply: list[bytes] = []
    # 对端 WILL ECHO(1) → 我们回 DONT 1；数据体保留 "abc"
    data = b"\xff\xfb\x01abc"
    assert tc._strip_iac(data, reply) == b"abc"
    assert reply == [b"\xff\xfe\x01"]

    # 对端 DO 3 → 我们回 WONT 3
    reply.clear()
    assert tc._strip_iac(b"\xff\xfd\x03x", reply) == b"x"
    assert reply == [b"\xff\xfc\x03"]

    # IAC IAC 是字面 0xFF
    reply.clear()
    assert tc._strip_iac(b"a\xff\xffb", reply) == b"a\xffb"
    assert reply == []

    # 子协商整段丢弃
    reply.clear()
    assert tc._strip_iac(b"a\xff\xfa\x18\x01\xff\xf0b", reply) == b"ab"


class _FakeConsole(threading.Thread):
    """最小 telnet 服务端：发 IAC 协商 + 回显命令 + 提示符。"""

    def __init__(self, greet: bytes, reply: bytes) -> None:
        super().__init__(daemon=True)
        self.greet = greet
        self.reply = reply
        self.received = b""
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]

    def run(self) -> None:
        conn, _ = self.sock.accept()
        with conn:
            conn.sendall(self.greet)
            conn.settimeout(1.0)
            buf = b""
            try:
                # 第一包可能只有我们的 IAC 应答，循环到命令正文行尾
                while b"\n" not in buf:
                    chunk = conn.recv(1024)
                    if not chunk:
                        break
                    buf += chunk
            except socket.timeout:
                pass
            self.received = buf
            if self.reply:
                conn.sendall(self.reply)
        self.sock.close()


def test_telnet_write_read_until_roundtrip() -> None:
    server = _FakeConsole(greet=b"\xff\xfb\x01login: ", reply=b"shell# ")
    server.start()
    tn = tc.Telnet("127.0.0.1", server.port, timeout=2)
    try:
        banner = tn.read_until(b"login: ", timeout=2)
        assert banner == b"login: "  # IAC 已剥离
        tn.write(b"root\n")
        out = tn.read_until(b"# ", timeout=2)
        assert out == b"shell# "
    finally:
        tn.close()
    server.join(timeout=2)
    # 服务端会先收到我们的 IAC 应答（DONT 1），再接命令正文
    assert server.received.endswith(b"root\n")


def test_read_until_timeout_returns_partial() -> None:
    server = _FakeConsole(greet=b"partial", reply=b"")
    server.start()
    tn = tc.Telnet("127.0.0.1", server.port, timeout=1)
    try:
        out = tn.read_until(b"never-comes", timeout=0.3)
        assert out == b"partial"
    finally:
        tn.close()


def test_read_until_eof_raises() -> None:
    server = _FakeConsole(greet=b"bye", reply=b"")
    server.start()
    tn = tc.Telnet("127.0.0.1", server.port, timeout=1)
    try:
        # 服务端 greet 后 1s 无客户端数据即关闭；读不到 expected → EOFError
        with pytest.raises(EOFError):
            tn.read_until(b"absent", timeout=3)
    finally:
        tn.close()


def test_expect_returns_index_and_match() -> None:
    server = _FakeConsole(greet=b"\xff\xfb\x01localhost login: ", reply=b"shell# ")
    server.start()
    tn = tc.Telnet("127.0.0.1", server.port, timeout=2)
    try:
        idx, match, buf = tn.expect([rb"ogin:\s*$", rb"login:", rb"[#$>]\s*$"], timeout=2)
        assert idx == 0
        assert b"ogin:" in buf
        tn.write(b"root\n")
        idx2, _m2, buf2 = tn.expect([rb"[#$>]\s*$"], timeout=2)
        assert idx2 == 0 and buf2.endswith(b"shell# ")
    finally:
        tn.close()


def test_read_very_eager_nonblocking() -> None:
    server = _FakeConsole(greet=b"data", reply=b"")
    server.start()
    tn = tc.Telnet("127.0.0.1", server.port, timeout=1)
    try:
        first = tn.read_very_eager()
        assert b"data" in first
    finally:
        tn.close()
