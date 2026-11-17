"""Python 3.13+ telnetlib 最小兼容层（socket 实现）。

标准库 ``telnetlib`` 在 Python 3.13 被移除，而 ptm-atomic 的 uv tool 环境为
Python 3.14（``uv tool install`` 默认最新解释器），导致所有走 telnet 控制台的
op（``fw_check_bridge_domain`` / ``fw_check_bvi_interface_config`` /
``fw_verify_process_state`` / tgfw-cli 会话）报
``RUNNER_SHELL_CONNECT_FAILED: telnetlib is not available``。

本模块实现 ``telnetlib.Telnet`` 的最小兼容子集，仅覆盖 ssh.py 的两个调用点：

- ``Telnet(host, port, timeout)`` —— 建连
- ``write(bytes)`` / ``read_until(expected, timeout)`` / ``read_very_eager()``
- ``close()`` / 上下文管理协议

协议处理：串口服务器（如 10.113.53.253:10001）会主动发 IAC 协商，不做应答会
让后续 read_until 读到协商字节；本实现按 RFC 854 回 DONT/WONT 拒绝所有选项，
并丢弃子协商（``IAC SB ... IAC SE``）。``IAC IAC`` 视为字面 0xFF。

行为与 telnetlib 对齐：``read_until`` 超时返回**已收内容**（不抛异常），对端关闭
且未见 expected 时抛 ``EOFError``（调用方据此判连接中断）。
"""

from __future__ import annotations

import re
import socket
import time
from typing import Any, Optional

IAC = 0xFF   # Interpret As Command
DONT = 0xFE
DO = 0xFD
WONT = 0xFC
WILL = 0xFB
SB = 0xFA
GA = 0xF9
SE = 0xF0

_OPT_NEGOTIATION = {WILL: DONT, DO: WONT}  # 对端 WILL -> 我们 DONT；对端 DO -> 我们 WONT


def _strip_iac(data: bytes, reply: list[bytes]) -> bytes:
    """剥离 telnet 控制序列，把需要应答的协商写进 reply。"""
    out = bytearray()
    i = 0
    n = len(data)
    while i < n:
        byte = data[i]
        if byte != IAC:
            out.append(byte)
            i += 1
            continue
        if i + 1 >= n:
            break  # 半包 IAC，丢弃（下轮重读）
        cmd = data[i + 1]
        if cmd == IAC:
            out.append(IAC)
            i += 2
        elif cmd in _OPT_NEGOTIATION:
            if i + 2 >= n:
                break
            option = data[i + 2]
            reply.append(bytes([IAC, _OPT_NEGOTIATION[cmd], option]))
            i += 3
        elif cmd == SB:
            # 子协商：丢到 IAC SE
            j = i + 2
            while j + 1 < n and not (data[j] == IAC and data[j + 1] == SE):
                j += 1
            i = j + 2 if j + 1 < n else n
        elif cmd in (DONT, WONT):
            i += 3 if i + 2 < n else n
        else:
            i += 2  # 两字节命令（NOP/GA 等）
    return bytes(out)


class Telnet:
    """``telnetlib.Telnet`` 的最小兼容实现。"""

    def __init__(self, host: str, port: int = 23, timeout: Optional[float] = None) -> None:
        self.host = host
        self.port = int(port)
        self.timeout = timeout
        self.sock = socket.create_connection((host, self.port), timeout=timeout)
        self.sock.settimeout(timeout)
        self._closed = False

    # -- 写 ---------------------------------------------------------------
    def write(self, buf: bytes) -> None:
        if self._closed:
            raise OSError("telnet connection is closed")
        self.sock.sendall(buf)

    # -- 读 ---------------------------------------------------------------
    def _recv(self, timeout: Optional[float]) -> bytes:
        """收一批数据并剥离 IAC；超时返回 b""，对端关闭抛 EOFError。"""
        self.sock.settimeout(timeout if timeout is not None else self.timeout)
        try:
            chunk = self.sock.recv(4096)
        except socket.timeout:
            return b""
        except OSError as exc:
            raise EOFError(f"telnet recv failed: {exc}") from exc
        if not chunk:
            raise EOFError("telnet connection closed by peer")
        replies: list[bytes] = []
        payload = _strip_iac(chunk, replies)
        for reply in replies:
            try:
                self.sock.sendall(reply)
            except OSError:
                pass
        return payload

    def read_until(self, expected: bytes, timeout: Optional[float] = None) -> bytes:
        """读到包含 expected 为止；超时返回已收内容（与 telnetlib 一致）。"""
        if not expected:
            raise ValueError("read_until requires a non-empty expected value")
        deadline = time.monotonic() + (timeout if timeout is not None else (self.timeout or 10.0))
        buf = bytearray()
        while expected not in buf:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            chunk = self._recv(min(remaining, 0.5))
            if not chunk:
                continue
            buf.extend(chunk)
        return bytes(buf)

    def expect(self, pattern_list, timeout: Optional[float] = None):
        """``telnetlib.Telnet.expect`` 兼容：返回 ``(index, match, buffer)``。

        pattern_list 为 bytes/str 正则（或已编译对象）列表；超时且无匹配时
        返回 ``(-1, None, 已收内容)``，对端关闭抛 ``EOFError``（与 telnetlib 一致）。
        """
        compiled = [
            p if hasattr(p, "search") else re.compile(p if isinstance(p, bytes) else p.encode())
            for p in pattern_list
        ]
        deadline = time.monotonic() + (
            timeout if timeout is not None else (self.timeout or 10.0)
        )
        buf = bytearray()
        while True:
            snapshot = bytes(buf)
            for index, rx in enumerate(compiled):
                match = rx.search(snapshot)
                if match is not None:
                    return index, match, snapshot
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return -1, None, snapshot
            chunk = self._recv(min(remaining, 0.5))
            if chunk:
                buf.extend(chunk)

    def read_very_eager(self) -> bytes:
        """非阻塞读尽当前可用数据（无数据返回 b""）。"""
        buf = bytearray()
        while True:
            chunk = self._recv(0.05)
            if not chunk:
                break
            buf.extend(chunk)
        return bytes(buf)

    def read_eager(self) -> bytes:
        return self.read_very_eager()

    # -- 生命周期 ---------------------------------------------------------
    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self.sock.close()
        except OSError:
            pass

    def __enter__(self) -> "Telnet":
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()
