# Scruff — The Server Hound 🐕

A small, opinionated watchdog for Linux machines. He patrols the box, sniffs around, and tells you when something smells off:

- disks getting too full
- suspicious numbers of failed SSH logins
- oversized or stale files in temporary directories
- unexpected listening ports
- zombie processes and serious memory hogs
- optional custom service checks

Scruff is not a full monitoring stack. He is a practical little watchdog with a good nose and a limited attention span.

## Features

- Python 3.8+
- No external dependencies
- Standalone CLI and importable module
- JSON output for automation
- Quiet mode for cron jobs
- Config via JSON or TOML-style config file
- Environment variable overrides
- Persistent state for remembered ports

## Installation

Clone or copy the files somewhere sensible, then make the script executable:

```bash
chmod +x scruff.py
```

No package install is required.

## Quick start

Run a patrol with defaults:

```bash
./scruff.py
```

Machine-readable output:

```bash
./scruff.py --json
```

Only say something when there are findings:

```bash
./scruff.py --quiet
```

Use a config file:

```bash
./scruff.py --config scruff.conf.example
```

## Example output

All clear:

```text
🐕 *tail wagging* All clear. Nothing to bark about.
```

With findings:

```text
🐕 WOOF!
  ‼️ [disk] Disk at / is 93% full. Bowl's nearly overflowing.
  ‼️ [processes] Memory hog detected: python3 using 61.2% of RAM.
🐕 *low growl*
  ⚠️ [ssh] 9 failed SSH attempts in the last 60 minutes. Scruff is watching the fence.
🐕 *ears up, head tilted*
  👀 [ports] Listening on new port(s): 9000. Scruff doesn't recognise these pawprints yet.
```

JSON output:

```json
{
  "status": "findings",
  "generated_at": "2026-03-15T20:00:00Z",
  "finding_count": 3,
  "exit_code": 1,
  "findings": [
    {
      "severity": "growl",
      "check": "ssh",
      "message": "9 failed SSH attempts in the last 60 minutes. Scruff is watching the fence."
    }
  ],
  "state_file": "/home/example/.scruff/state.json",
  "log_file": "/home/example/.scruff/scruff.log"
}
```

## Exit codes

Scruff uses simple exit codes so he plays nicely with cron and scripts:

- `0`: all clear
- `1`: findings present, but no `bark`
- `2`: at least one `bark`
- `3`: configuration error

## Configuration

Scruff ships with reasonable defaults:

- state in `~/.scruff/`
- known ports: `22`, `80`, `443`
- known large file owners: `root`
- disk warnings at `80%` and `90%`

You can override these with a config file or environment variables.

### Config file formats

Scruff accepts:

- `.json`
- `.toml`
- `.conf` (parsed as TOML-style config)

See `scruff.conf.example` for a full example.

### Environment variables

Every top-level config key can also be overridden with a `SCRUFF_` prefix.

Examples:

```bash
export SCRUFF_DISK_GROWL_PERCENT=75
export SCRUFF_DISK_BARK_PERCENT=90
export SCRUFF_KNOWN_PORTS=22,80,443,8080
export SCRUFF_TMP_DIRS=/tmp,/var/tmp
./scruff.py
```

### Key config options

| Key | Meaning |
| --- | --- |
| `state_dir` | Base directory for Scruff state. If you do not set `state_file` or `log_file`, they default under this directory. |
| `state_file` | JSON file used to remember patrol state |
| `log_file` | Patrol log file |
| `disk_mounts` | Mount points to inspect |
| `disk_growl_percent` | Disk usage threshold for a growl |
| `disk_bark_percent` | Disk usage threshold for a bark |
| `ssh_window_minutes` | Lookback window for failed SSH attempts |
| `ssh_growl_threshold` | Failed SSH count for a growl |
| `ssh_bark_threshold` | Failed SSH count for a bark |
| `tmp_dirs` | Temporary directories to patrol |
| `tmp_max_depth` | Directory depth to scan under temp dirs |
| `tmp_large_file_mb` | Large-file threshold in MB |
| `tmp_old_file_days` | Age threshold for watched temp files |
| `tmp_watch_patterns` | Regex patterns for old temp files to report |
| `known_ports` | Baseline listening ports |
| `remember_ports` | Whether Scruff should learn new ports over time |
| `known_large_owners` | Owners allowed to have large temp files |
| `process_memory_bark_percent` | RAM usage percentage that triggers a bark |
| `service_checks` | Named shell commands for optional service checks |

## Privileges and visibility

Scruff works best with full system visibility. For some checks, that means running as `root`, with `sudo`, or in an environment where your user can read the relevant logs and process/network information.

Full visibility matters for:

- SSH auth logs via `journalctl`, `/var/log/auth.log`, or `/var/log/secure`
- listening-port inspection via `ss`
- process inspection via `ps`
- seeing temp files owned by other users in protected locations

If you run Scruff as an unprivileged user, he still patrols what he can see, but he may only have a partial scent trail. In that case Scruff emits `growl` or `alert` findings telling you what could not be checked cleanly, instead of pretending everything is fine.

That means:

- missing tools are reported
- unreadable auth logs are reported
- partial SSH visibility is reported
- inaccessible or invalid configured paths are reported

If you want the quietest and most trustworthy patrols on a server, run Scruff with enough privilege to read the things you expect him to monitor.

## Custom service checks

Scruff does not assume any specific service should exist on your machine.

If you want him to keep an eye on something, add a named command under `service_checks` in your config. A non-zero exit code becomes an alert.

Example:

```toml
[service_checks]
web = "systemctl is-active --quiet nginx"
worker = "pgrep -f my-worker-process >/dev/null"
```

That keeps the script generic while still letting you teach Scruff what “normal” means in your own environment.

## Importing Scruff from Python

```python
import scruff

config = scruff.load_config("scruff.conf.example")
findings = scruff.patrol(config)
print(scruff.format_report(findings))
```

## Suggested cron usage

Run every 10 or 15 minutes and only print when there is something to say:

```cron
*/15 * * * * /path/to/scruff.py --quiet
```

Or emit JSON for a wrapper script:

```cron
*/15 * * * * /path/to/scruff.py --json --quiet
```

If you use cron as a non-root user, expect partial visibility warnings unless your account can read the relevant logs and system state.

## What Scruff is not

Scruff is not a security tool, an intrusion detection system, or a replacement for proper monitoring. He is a small dog who notices things. If you need serious infrastructure observability, look elsewhere. If you want a quick heads-up when your disk is full or someone's brute-forcing SSH, Scruff's your dog.

## Notes

- **Service checks use `shell=True`**. Only configure commands you trust. Scruff runs them as-is.
- Port learning is stateful. Scruff remembers newly seen ports in the state file when `remember_ports` is enabled.
- SSH detection uses `journalctl` when available, then falls back to common auth logs.
- When falling back to auth logs, Scruff filters entries to the configured SSH time window instead of barking about ancient pawprints.
- State and log files are created with mode `0600`.
- Temporary-file checks are intentionally conservative. Tune them for your machine.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT. See [LICENSE](LICENSE).
