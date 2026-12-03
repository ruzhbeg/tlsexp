#!/usr/bin/env python3
'''Host list parsing and expiry evaluation for tlsexp.'''

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_PORT = 443
DEFAULT_DAYS = 21


@dataclass(frozen=True)
class HostEntry:
    host: str
    port: int = DEFAULT_PORT
    label: str = ''

    @property
    def display(self) -> str:
        return self.label or f'{self.host}:{self.port}'


@dataclass(frozen=True)
class CheckResult:
    entry: HostEntry
    expires_at: datetime | None
    days_left: int | None
    status: str
    detail: str = ''


def _parse_port(value: str) -> int:
    try:
        port = int(value)
    except ValueError as exc:
        raise ValueError(f'invalid port {value!r}') from exc
    if not 1 <= port <= 65535:
        raise ValueError(f'port out of range: {port}')
    return port


def parse_host_line(line: str) -> HostEntry | None:
    text = line.strip()
    if not text or text.startswith('#'):
        return None
    if '#' in text:
        text = text.split('#', 1)[0].strip()
    if not text:
        return None
    label = ''
    if '=' in text:
        label, text = (part.strip() for part in text.split('=', 1))
    port = DEFAULT_PORT
    host = text
    if text.startswith('['):
        end = text.find(']')
        if end == -1:
            raise ValueError('unclosed IPv6 bracket')
        host = text[1:end]
        rest = text[end + 1:]
        if rest:
            if not rest.startswith(':'):
                raise ValueError('invalid IPv6 port')
            port = _parse_port(rest[1:])
    elif text.count(':') == 1:
        host, port_text = text.rsplit(':', 1)
        port = _parse_port(port_text)
    if not host:
        raise ValueError('missing host')
    if any(char.isspace() for char in host):
        raise ValueError('host contains whitespace')
    return HostEntry(host=host, port=port, label=label)


def load_hosts(path: Path) -> list[HostEntry]:
    try:
        lines = Path(path).read_text(encoding='utf-8').splitlines()
    except OSError as exc:
        raise ValueError(f'cannot read {path}: {exc}') from exc
    entries = []
    for number, line in enumerate(lines, 1):
        try:
            entry = parse_host_line(line)
        except ValueError as exc:
            raise ValueError(f'{path}:{number}: {exc}') from exc
        if entry is not None:
            entries.append(entry)
    if not entries:
        raise ValueError(f'{path}: no hosts found')
    return entries


def evaluate(entry: HostEntry, expires_at: datetime, threshold_days: int, now: datetime | None = None) -> CheckResult:
    current = now or datetime.now(timezone.utc)
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    remaining = (expires_at - current).total_seconds()
    days_left = int(remaining // 86400)
    if remaining < 0:
        status = 'expired'
    elif remaining < threshold_days * 86400:
        status = 'warn'
    else:
        status = 'ok'
    detail = 'expires ' + expires_at.date().isoformat()
    return CheckResult(entry=entry, expires_at=expires_at, days_left=days_left, status=status, detail=detail)


def format_table(results: list[CheckResult]) -> str:
    headers = ('HOST', 'STATUS', 'DAYS', 'EXPIRES', 'DETAIL')
    rows = [headers]
    for result in results:
        expires = result.expires_at.date().isoformat() if result.expires_at else '-'
        days = str(result.days_left) if result.days_left is not None else '-'
        rows.append((result.entry.display, result.status, days, expires, result.detail))
    widths = [max(len(row[index]) for row in rows) for index in range(len(headers))]
    lines = []
    for row in rows:
        cells = [row[index].ljust(widths[index]) for index in range(len(headers))]
        lines.append('  '.join(cells).rstrip())
    return '\n'.join(lines)


def format_json(results: list[CheckResult]) -> str:
    payload = []
    for result in results:
        payload.append({
            'host': result.entry.host,
            'port': result.entry.port,
            'label': result.entry.label,
            'status': result.status,
            'days_left': result.days_left,
            'expires_at': result.expires_at.isoformat() if result.expires_at else None,
            'detail': result.detail,
        })
    return json.dumps(payload, indent=2)
