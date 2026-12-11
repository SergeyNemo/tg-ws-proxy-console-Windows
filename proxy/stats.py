from __future__ import annotations


def _human_bytes(n: int) -> str:
    for unit in ('B', 'KB', 'MB', 'GB'):
        if abs(n) < 1024:
            return f"{n:.1f}{unit}"
        n /= 1024
    return f"{n:.1f}TB"


class Stats:
    def __init__(self):
        self.connections_total        = 0
        self.connections_active       = 0
        self.connections_ws           = 0
        self.connections_cfproxy      = 0
        self.connections_h2           = 0
        self.h2_tcp_connections       = 0
        self.h2_requests              = 0
        self.h2_errors                = 0
        self.connections_tcp_fallback = 0
        self.connections_http_rejected = 0
        self.connections_passthrough  = 0
        self.ws_errors                = 0
        self.pool_hits                = 0
        self.pool_misses              = 0
        self.bytes_up                 = 0
        self.bytes_down               = 0

    def summary(self) -> str:
        pool_total = self.pool_hits + self.pool_misses
        pool_s = (f"{self.pool_hits}/{pool_total}" if pool_total else "n/a")
        return (f"total={self.connections_total} active={self.connections_active} "
                f"ws={self.connections_ws} "
                f"cf={self.connections_cfproxy} "
                f"h2={self.connections_h2} "
                f"h2_tcp={self.h2_tcp_connections} "
                f"h2_req={self.h2_requests} "
                f"h2_err={self.h2_errors} "
                f"tcp_fb={self.connections_tcp_fallback} "
                f"http_pt={self.connections_http_rejected} "
                f"pass={self.connections_passthrough} "
                f"err={self.ws_errors} "
                f"pool={pool_s} "
                f"up={_human_bytes(self.bytes_up)} "
                f"down={_human_bytes(self.bytes_down)}")


stats = Stats()
