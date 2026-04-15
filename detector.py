import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Dict, Deque

RATE_LIMIT_WINDOW   = 10
RATE_LIMIT_MAX_REQ  = 60
BLOCK_DURATION      = 30
ATTACK_THRESHOLD    = 40

@dataclass
class IPStats:
    request_times: Deque[float] = field(default_factory=deque)
    blocked_until: float        = 0.0
    total_requests: int         = 0
    blocked_count:  int         = 0

class DDoSDetector:
    def __init__(self):
        self._stats: Dict[str, IPStats] = defaultdict(IPStats)
        self.attack_events: list        = []
        self.total_blocked_requests: int = 0

    def check_request(self, ip: str) -> dict:
        now   = time.time()
        stats = self._stats[ip]
        stats.total_requests += 1

        if stats.blocked_until and now > stats.blocked_until:
            stats.blocked_until = 0.0

        if stats.blocked_until:
            self.total_blocked_requests += 1
            remaining = int(stats.blocked_until - now)
            return {"allowed": False, "blocked": True, "suspicious": True,
                    "req_count": self._window_count(stats, now),
                    "message": f"IP заблокирован ещё на {remaining} с."}

        stats.request_times.append(now)
        self._prune_old(stats, now)
        req_count = len(stats.request_times)

        if req_count > RATE_LIMIT_MAX_REQ:
            stats.blocked_until = now + BLOCK_DURATION
            stats.blocked_count += 1
            self.total_blocked_requests += 1
            event = {"time": now, "ip": ip, "req_count": req_count, "type": "BLOCK",
                     "message": f"IP {ip} заблокирован ({req_count} запросов за {RATE_LIMIT_WINDOW} с)"}
            self.attack_events.append(event)
            return {"allowed": False, "blocked": True, "suspicious": True,
                    "req_count": req_count, "message": event["message"]}

        suspicious = req_count > ATTACK_THRESHOLD
        if suspicious:
            event = {"time": now, "ip": ip, "req_count": req_count, "type": "SUSPICIOUS",
                     "message": f"Подозрительная активность с {ip}: {req_count} запросов за {RATE_LIMIT_WINDOW} с"}
            if not self.attack_events or self.attack_events[-1]["ip"] != ip \
                    or self.attack_events[-1]["type"] != "SUSPICIOUS":
                self.attack_events.append(event)

        return {"allowed": True, "blocked": False, "suspicious": suspicious,
                "req_count": req_count, "message": "OK" if not suspicious else "Подозрительная активность"}

    def get_stats(self) -> dict:
        now = time.time()
        blocked_ips = [
            {"ip": ip, "blocked_until": int(s.blocked_until - now),
             "total_requests": s.total_requests, "blocked_count": s.blocked_count}
            for ip, s in self._stats.items()
            if s.blocked_until and now < s.blocked_until
        ]
        return {
            "total_ips": len(self._stats),
            "blocked_ips": blocked_ips,
            "blocked_ips_count": len(blocked_ips),
            "total_blocked_requests": self.total_blocked_requests,
            "recent_attack_events": self.attack_events[-10:],
            "attack_detected": bool(blocked_ips) or self._recent_suspicious(now),
            "config": {"window_seconds": RATE_LIMIT_WINDOW, "max_requests": RATE_LIMIT_MAX_REQ,
                       "block_duration": BLOCK_DURATION, "attack_threshold": ATTACK_THRESHOLD},
        }

    def get_ip_stats(self, ip: str) -> dict:
        now   = time.time()
        stats = self._stats.get(ip)
        if not stats:
            return {"ip": ip, "known": False}
        self._prune_old(stats, now)
        return {"ip": ip, "known": True, "current_window": len(stats.request_times),
                "total_requests": stats.total_requests, "blocked_count": stats.blocked_count,
                "is_blocked": bool(stats.blocked_until and now < stats.blocked_until),
                "blocked_until": max(0, int(stats.blocked_until - now))}

    def _prune_old(self, stats: IPStats, now: float) -> None:
        cutoff = now - RATE_LIMIT_WINDOW
        while stats.request_times and stats.request_times[0] < cutoff:
            stats.request_times.popleft()

    def _window_count(self, stats: IPStats, now: float) -> int:
        self._prune_old(stats, now)
        return len(stats.request_times)

    def _recent_suspicious(self, now: float) -> bool:
        return any(e["type"] == "SUSPICIOUS" and now - e["time"] < 60 for e in self.attack_events)
