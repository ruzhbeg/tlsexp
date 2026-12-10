# tlsexp

Check TLS certificate expiry for a list of hosts and exit non-zero when any certificate is below the warning threshold.

## Quick start

```sh
python -m tlsexp hosts.txt --days 21
```

The command reads one host per line, connects on port 443 by default, and prints a table of days remaining.

## Host file

One host per line. Add `:port` when the service is not on 443. Add `label=` to control the display name.

```text
mail.internal.test
api.internal.test:8443
status=status.internal.test
```

Lines starting with `#` and blank lines are ignored.

## Options

| Flag | Default | Purpose |
| --- | --- | --- |
| `--days N` | `21` | Warn when a certificate has fewer than N days left. |
| `--timeout S` | `5` | Connection timeout in seconds. |
| `--json` | off | Print JSON instead of a table. |
| `--csv PATH` | none | Write the same results to a CSV file. |
| `--quiet` | off | Suppress table and JSON output. |

## Example output

```text
HOST                  STATUS  DAYS  EXPIRES     DETAIL
mail.internal.test    ok      34    2030-02-04  expires 2030-02-04
api.internal.test     warn    8     2030-01-09  expires 2030-01-09
status.internal.test  ok      71    2030-03-13  expires 2030-03-13
```

Exit status is designed for cron jobs and CI checks.

| Code | Meaning |
| --- | --- |
| `0` | Every certificate is at or above the threshold. |
| `1` | At least one certificate is below the threshold, expired, or unreachable. |
| `2` | The host file or output path could not be read or written. |

## JSON and CSV

Use JSON for scripts and CSV for spreadsheet exports.

```sh
python -m tlsexp hosts.txt --json
python -m tlsexp hosts.txt --csv report.csv
```

## Development

Run the unit tests with the standard library test runner.

```sh
python -m unittest discover -s tests
```

Certificate verification is disabled for the expiry lookup so self-signed and internal certificates can still be checked. The tool reports expiry only; it does not validate trust chains.

## License

MIT. See LICENSE.
