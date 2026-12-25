# SPDX-License-Identifier: GPL-2.0-only
"""Socket options for AWDL: a link that hops channels, so packets come in bursts with gaps between
them, round trips swing from 1 to some 200 ms, and now and then nothing passes for seconds."""

from __future__ import annotations

import logging
from pathlib import Path
import socket

LOG = logging.getLogger(__name__)

# asm-generic/socket.h, linux/tcp.h: not in Python's socket module
SO_SNDBUFFORCE = getattr(socket, "SO_SNDBUFFORCE", 32)
SO_RCVBUFFORCE = getattr(socket, "SO_RCVBUFFORCE", 33)
TCP_RTO_MAX_MS = getattr(socket, "TCP_RTO_MAX_MS", 44)  # kernel 6.15

BUFFER = 8 * 1024 * 1024
# Unsent bytes a TCP socket takes in advance: enough to fill a burst, little enough that progress
# and cancelling follow what really went out
UNSENT = 1024 * 1024
# TCP answers each lost retransmission by doubling its timer: after an 18 s gap it can sit idle for
# another half minute with the link long back.
RTO_MAX_MS = 1300
DEAD_PEER_MS = 120_000


def _opt(sock: socket.socket, level: int, name: int, val: int) -> bool:
    try:
        sock.setsockopt(level, name, val)
        return True
    except OSError:
        return False


def grow_buffer(sock: socket.socket, receive: bool, size: int = BUFFER) -> bool:
    """A big fixed buffer. False if we may not have one (not root and a small net.core.*mem_max)."""
    force, plain, limit = ((SO_RCVBUFFORCE, socket.SO_RCVBUF, "rmem_max") if receive
                           else (SO_SNDBUFFORCE, socket.SO_SNDBUF, "wmem_max"))
    if _opt(sock, socket.SOL_SOCKET, force, size):
        return True
    try:
        allowed = int(Path("/proc/sys/net/core", limit).read_text())
    except (OSError, ValueError):
        return False
    return allowed >= size // 4 and _opt(sock, socket.SOL_SOCKET, plain, size)


def tune_tcp(sock: socket.socket) -> None:
    """For a listener (accepted connections inherit all of it) or before connect().

    The buffers are fixed on purpose. The kernel's autotuning opens the receive window by what
    arrived in the last round trip, which on a link that delivers in bursts stays near 200 KB:
    three quarters of a transfer went by waiting for the window. Where a big buffer is not allowed
    autotuning is still better than the small one we would get.
    """
    tcp = socket.IPPROTO_TCP
    grow_buffer(sock, receive=True)
    if grow_buffer(sock, receive=False):
        _opt(sock, tcp, socket.TCP_NOTSENT_LOWAT, UNSENT)
    _opt(sock, tcp, socket.TCP_NODELAY, 1)
    # Notice a peer that walked away while the connection is idle. With TCP_USER_TIMEOUT (below) the
    # kernel goes by that instead of the count: after some two minutes, else after a minute and a half.
    _opt(sock, socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    _opt(sock, tcp, socket.TCP_KEEPIDLE, 30)
    _opt(sock, tcp, socket.TCP_KEEPINTVL, 10)
    _opt(sock, tcp, socket.TCP_KEEPCNT, 6)
    # Keep knocking at least every 1.3 s, and give up by the clock. Capped retries use up the
    # kernel's retry count in 20 s, so the cap is only good together with the other two.
    if (_opt(sock, tcp, socket.TCP_USER_TIMEOUT, DEAD_PEER_MS)
            and _opt(sock, tcp, TCP_RTO_MAX_MS, RTO_MAX_MS)):
        _opt(sock, tcp, socket.TCP_SYNCNT, 120)
