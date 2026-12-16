from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import unquote, urlparse

from crawler.security import USER_AGENT, HttpFetcherFn, safe_http_fetch


@dataclass(slots=True)
class _RobotRule:
    allow: bool
    pattern: str
    regex: re.Pattern[str]


@dataclass(slots=True)
class _RobotGroup:
    user_agents: list[str] = field(default_factory=list)
    rules: list[_RobotRule] = field(default_factory=list)
    crawl_delay: Optional[float] = None


def _compile_robots_pattern(pattern: str) -> re.Pattern[str]:
    end_anchor = pattern.endswith('$')
    core = pattern[:-1] if end_anchor else pattern
    parts = [re.escape(seg) for seg in core.split('*')]
    regex_str = '^' + '.*'.join(parts) + ('$' if end_anchor else '')
    return re.compile(regex_str)


def _extract_product_token(user_agent: str) -> str:
    token = (user_agent or '').strip().split('/', 1)[0].split(' ', 1)[0].lower()
    return token


class RobotsPolicy:
    """RFC 9309-compliant robots.txt rule evaluator with multi-User-Agent group support."""

    def __init__(
        self,
        groups: Optional[list[_RobotGroup]] = None,
        *,
        allow_all: bool = False,
        disallow_all: bool = False,
    ) -> None:
        self.groups: list[_RobotGroup] = groups or []
        self.allow_all = allow_all
        self.disallow_all = disallow_all

    @classmethod
    def parse(cls, text: str) -> RobotsPolicy:
        groups: list[_RobotGroup] = []
        current_group: Optional[_RobotGroup] = None
        seen_rule_in_group = False

        for raw_line in text.splitlines():
            line = raw_line.split('#', 1)[0].strip()
            if not line or ':' not in line:
                continue

            directive, raw_val = line.split(':', 1)
            key = directive.strip().lower()
            val = raw_val.strip()

            if key == 'user-agent':
                agent_token = val.lower()
                if not agent_token:
                    continue
                if current_group is None or seen_rule_in_group:
                    current_group = _RobotGroup()
                    groups.append(current_group)
                    seen_rule_in_group = False
                current_group.user_agents.append(agent_token)
            elif key in ('allow', 'disallow'):
                if current_group is None:
                    continue
                seen_rule_in_group = True
                if key == 'disallow' and val == '':
                    # Empty Disallow means no restriction for this rule line
                    continue
                if not val.startswith('/') and not val.startswith('*'):
                    val = '/' + val
                current_group.rules.append(
                    _RobotRule(
                        allow=(key == 'allow'),
                        pattern=val,
                        regex=_compile_robots_pattern(val),
                    )
                )
            elif key == 'crawl-delay':
                if current_group is None:
                    continue
                seen_rule_in_group = True
                try:
                    delay_val = float(val)
                    if delay_val >= 0:
                        current_group.crawl_delay = delay_val
                except ValueError:
                    pass

        return cls(groups=groups)

    def _select_groups(self, user_agent: str) -> list[_RobotGroup]:
        product = _extract_product_token(user_agent)
        ua_low = (user_agent or '').strip().lower()

        best_len = 0
        specific_groups: list[_RobotGroup] = []

        for grp in self.groups:
            matched_len = 0
            for token in grp.user_agents:
                if token == '*':
                    continue
                token_prod = _extract_product_token(token)
                if product and token_prod and (
                    product.startswith(token_prod) or token_prod == product or token in ua_low
                ):
                    matched_len = max(matched_len, len(token))
            if matched_len > 0:
                if matched_len > best_len:
                    best_len = matched_len
                    specific_groups = [grp]
                elif matched_len == best_len:
                    specific_groups.append(grp)

        if specific_groups:
            return specific_groups

        return [grp for grp in self.groups if '*' in grp.user_agents]

    def can_fetch(self, user_agent: str, url: str) -> bool:
        if self.disallow_all:
            return False
        if self.allow_all:
            return True

        selected = self._select_groups(user_agent)
        if not selected:
            return True

        parsed = urlparse(url)
        raw_path = parsed.path or '/'
        target = f'{raw_path}?{parsed.query}' if parsed.query else raw_path
        decoded_target = unquote(target)

        best_len = -1
        best_allow = True

        for grp in selected:
            for rule in grp.rules:
                if rule.regex.search(target) or (decoded_target != target and rule.regex.search(decoded_target)):
                    rule_len = len(rule.pattern)
                    if rule_len > best_len or (rule_len == best_len and rule.allow and not best_allow):
                        best_len = rule_len
                        best_allow = rule.allow

        return best_allow

    def crawl_delay(self, user_agent: str) -> Optional[float]:
        if self.disallow_all or self.allow_all:
            return None
        delays = [grp.crawl_delay for grp in self._select_groups(user_agent) if grp.crawl_delay is not None]
        return max(delays) if delays else None


class RobotsPolicyChecker:
    """Fetches, caches, and enforces per-domain robots.txt permissions and crawl delays safely across threads."""

    def __init__(self, fetcher: Optional[HttpFetcherFn] = None) -> None:
        self._fetcher = fetcher or (lambda u, t: safe_http_fetch(u, timeout_sec=t))
        self._policies: dict[str, RobotsPolicy] = {}
        self._last_request_at: dict[str, float] = {}
        self._lock = threading.Lock()
        self._origin_locks: dict[str, threading.Lock] = {}
        self._host_locks: dict[str, threading.Lock] = {}

    def _get_origin_lock(self, origin: str) -> threading.Lock:
        with self._lock:
            lock = self._origin_locks.get(origin)
            if lock is None:
                lock = threading.Lock()
                self._origin_locks[origin] = lock
            return lock

    def _get_host_lock(self, host: str) -> threading.Lock:
        with self._lock:
            lock = self._host_locks.get(host)
            if lock is None:
                lock = threading.Lock()
                self._host_locks[host] = lock
            return lock

    def _load_policy(self, origin: str) -> RobotsPolicy:
        with self._lock:
            cached = self._policies.get(origin)
        if cached is not None:
            return cached

        with self._get_origin_lock(origin):
            with self._lock:
                cached = self._policies.get(origin)
            if cached is not None:
                return cached

            robots_url = f'{origin}/robots.txt'
            try:
                resp = self._fetcher(robots_url, 6)
                if 200 <= resp.status < 300:
                    text = resp.body.decode('utf-8', errors='replace')
                    policy = RobotsPolicy.parse(text)
                elif resp.status in (401, 403):
                    # Treat forbidden robots.txt conservatively as disallow-all
                    policy = RobotsPolicy(disallow_all=True)
                else:
                    policy = RobotsPolicy(allow_all=True)
            except ValueError:
                # Propagate SSRF rejections or invalid URLs conservatively as disallow
                policy = RobotsPolicy(disallow_all=True)
            except Exception:
                policy = RobotsPolicy(allow_all=True)

            with self._lock:
                self._policies[origin] = policy
            return policy

    def can_fetch(self, url: str) -> tuple[bool, float]:
        """Return (allowed, recommended_delay_seconds)."""
        parsed = urlparse(url)
        origin = f'{parsed.scheme}://{parsed.netloc}'
        policy = self._load_policy(origin)
        allowed = policy.can_fetch(USER_AGENT, url)
        delay = policy.crawl_delay(USER_AGENT)
        return bool(allowed), float(delay) if delay is not None else 0.0

    def wait_for_rate_limit(self, host: str, min_delay_ms: int, robots_delay_sec: float = 0.0) -> None:
        required_sec = max(min_delay_ms / 1000.0, robots_delay_sec, 0.05)
        with self._get_host_lock(host):
            last_ts = self._last_request_at.get(host)
            if last_ts is not None:
                elapsed = time.monotonic() - last_ts
                if elapsed < required_sec:
                    time.sleep(required_sec - elapsed)
            self._last_request_at[host] = time.monotonic()

