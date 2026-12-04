#!/usr/bin/env python3
'''Check TLS certificate expiry for hosts listed in a text file.'''

import argparse
import csv
import json
import socket
import ssl
import sys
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


def fetch_expiry(host: str, port: int, timeout: float) -> datetime:
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with context.wrap_socket(raw, server_hostname=host) as tls:
            cert = tls.getpeercert()
    if not cert or 'notAfter' not in cert:
        raise ValueError('certificate has no notAfter field')
    timestamp = ssl.cert_time_to_seconds(cert['notAfter'])
    return datetime.fromtimestamp(timestamp, tz=timezone.utc)


def check_host(entry: HostEntry, threshold_days: int, timeout: float = 5.0, now: datetime | None = None) -> CheckResult:
    try:
        expires_at = fetch_expiry(entry.host, entry.port, timeout)
    except (OSError, ssl.SSLError, ValueError) as exc:
        return CheckResult(entry=entry, expires_at=None, days_left=None, status='error', detail=str(exc))
    return evaluate(entry, expires_at, threshold_days, now)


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


def write_csv(path: Path, results: list[CheckResult]) -> None:
    with Path(path).open('w', encoding='utf-8', newline='') as handle:
        writer = csv.writer(handle)
        writer.writerow(('host', 'port', 'label', 'status', 'days_left', 'expires_at', 'detail'))
        for result in results:
            writer.writerow((
                result.entry.host,
                result.entry.port,
                result.entry.label,
                result.status,
                '' if result.days_left is None else result.days_left,
                result.expires_at.isoformat() if result.expires_at else '',
                result.detail,
            ))


def has_failures(results: list[CheckResult]) -> bool:
    return any(result.status != 'ok' for result in results)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog='tlsexp', description='Check TLS certificate expiry for a host list.')
    parser.add_argument('hosts', type=Path, help='file with one host or host:port per line')
    parser.add_argument('--days', type=int, default=DEFAULT_DAYS, help='warn below this many days (default: 21)')
    parser.add_argument('--timeout', type=float, default=5.0, help='connection timeout in seconds (default: 5)')
    parser.add_argument('--json', action='store_true', help='print JSON instead of a table')
    parser.add_argument('--csv', type=Path, help='also write results to a CSV file')
    parser.add_argument('--quiet', action='store_true', help='suppress table and JSON output')
    args = parser.parse_args(argv)
    if args.days < 0:
        parser.error('--days must be zero or greater')
    if args.timeout <= 0:
        parser.error('--timeout must be greater than zero')
    try:
        entries = load_hosts(args.hosts)
    except ValueError as exc:
        print(f'tlsexp: {exc}', file=sys.stderr)
        return 2
    results = [check_host(entry, args.days, args.timeout) for entry in entries]
    if not args.quiet:
        print(format_json(results) if args.json else format_table(results))
    if args.csv:
        try:
            write_csv(args.csv, results)
        except OSError as exc:
            print(f'tlsexp: cannot write {args.csv}: {exc}', file=sys.stderr)
            return 2
    return 1 if has_failures(results) else 0


if __name__ == '__main__':
    raise SystemExit(main())
