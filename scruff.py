#!/usr/bin/env python3
"""Scruff: a small, suspicious watchdog for Linux boxes.

Scruff patrols the machine, sniffs for oddities, and reports what smells off.
He is not a full security suite. He is a scruffy little watchdog with opinions.

Checks included:
- disk usage
- failed SSH logins
- large/old files in temporary directories
- listening ports
- zombie and memory-hungry processes
- optional custom service checks

The module can be imported and used programmatically, or run as a standalone CLI.
Python 3.8+ only. No external dependencies.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from dataclasses import dataclass, asdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

try:  # Python 3.11+
    import tomllib  # type: ignore[attr-defined]
except Exception:  # pragma: no cover - Python 3.8-3.10
    tomllib = None

DEFAULT_HOME = Path.home() / ".scruff"
DEFAULT_STATE_FILE = DEFAULT_HOME / "state.json"
DEFAULT_LOG_FILE = DEFAULT_HOME / "scruff.log"
DEFAULT_KNOWN_PORTS = [22, 80, 443]
DEFAULT_KNOWN_LARGE_OWNERS = ["root"]

MOODS = {
    "idle": "🐕 *curls up in a warm corner*",
    "sniffing": "🐕 *sniff sniff*",
    "alert": "🐕 *ears up, head tilted*",
    "growl": "🐕 *low growl*",
    "bark": "🐕 WOOF!",
    "happy": "🐕 *tail wagging*",
}

ENV_PREFIX = "SCRUFF_"
SYSLOG_TIMESTAMP_RE = re.compile(r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})\b")


@dataclass
class Finding:
    """A single thing Scruff noticed on patrol."""

    severity: str
    check: str
    message: str


DEFAULT_CONFIG: Dict[str, Any] = {
    "state_dir": str(DEFAULT_HOME),
    "state_file": str(DEFAULT_STATE_FILE),
    "log_file": str(DEFAULT_LOG_FILE),
    "disk_mounts": ["/"],
    "disk_growl_percent": 80,
    "disk_bark_percent": 90,
    "ssh_window_minutes": 60,
    "ssh_growl_threshold": 5,
    "ssh_bark_threshold": 20,
    "tmp_dirs": ["/tmp"],
    "tmp_max_depth": 2,
    "tmp_large_file_mb": 100,
    "tmp_old_file_days": 14,
    "tmp_watch_patterns": [],
    "known_ports": list(DEFAULT_KNOWN_PORTS),
    "remember_ports": True,
    "known_large_owners": list(DEFAULT_KNOWN_LARGE_OWNERS),
    "process_memory_bark_percent": 50.0,
    "zombie_report_limit": 5,
    "command_timeout_seconds": 10,
    "service_checks": {},
}


class ConfigError(Exception):
    """Raised when configuration cannot be loaded or validated."""


def run_command(command: Sequence[str], timeout: int = 10) -> Tuple[str, int]:
    """Run a command and return stripped stdout plus exit code.

    Failures such as missing binaries or timeouts return an empty stdout string
    and an exit code of -1.
    """
    try:
        result = subprocess.run(
            list(command),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return result.stdout.strip(), int(result.returncode)
    except Exception:
        return "", -1


def ensure_parent(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)


def ensure_private_file(path: Path) -> None:
    ensure_parent(path)
    if not path.exists():
        fd = os.open(str(path), os.O_CREAT | os.O_WRONLY, 0o600)
        os.close(fd)
    os.chmod(path, 0o600)


def load_json(path: Path) -> Dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ConfigError("JSON config must be an object at the top level.")
    return data


def parse_toml_value(raw: str) -> Any:
    raw = raw.strip()
    if not raw:
        raise ConfigError("Empty TOML value.")
    if raw.startswith('"') and raw.endswith('"'):
        return raw[1:-1].encode("utf-8").decode("unicode_escape")
    if raw.startswith("'") and raw.endswith("'"):
        return raw[1:-1]
    if raw.lower() in {"true", "false"}:
        return raw.lower() == "true"
    if raw.startswith("[") and raw.endswith("]"):
        inner = raw[1:-1].strip()
        if not inner:
            return []
        lexer = shlex.shlex(inner, posix=True)
        lexer.whitespace = ","
        lexer.whitespace_split = True
        lexer.commenters = ""
        return [parse_toml_value(token.strip()) for token in lexer if token.strip()]
    if re.fullmatch(r"-?\d+", raw):
        return int(raw)
    if re.fullmatch(r"-?\d+\.\d+", raw):
        return float(raw)
    raise ConfigError("Unsupported TOML value: {0}".format(raw))


def strip_toml_comment(raw_line: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    result: List[str] = []

    for char in raw_line:
        if char == "#" and not in_single and not in_double:
            break
        result.append(char)
        if escaped:
            escaped = False
            continue
        if char == "\\" and in_double:
            escaped = True
            continue
        if char == '"' and not in_single:
            in_double = not in_double
            continue
        if char == "'" and not in_double:
            in_single = not in_single
    return "".join(result).strip()


def load_toml(path: Path) -> Dict[str, Any]:
    if tomllib is not None:
        with path.open("rb") as handle:
            data = tomllib.load(handle)
        if not isinstance(data, dict):
            raise ConfigError("TOML config must be a table at the top level.")
        return data

    data: Dict[str, Any] = {}
    current: Dict[str, Any] = data
    with path.open("r", encoding="utf-8") as handle:
        for line_number, raw_line in enumerate(handle, start=1):
            line = strip_toml_comment(raw_line)
            if not line:
                continue
            if line.startswith("[") and line.endswith("]"):
                section_name = line[1:-1].strip()
                if not section_name:
                    raise ConfigError("Empty TOML section on line {0}.".format(line_number))
                target = data
                for part in section_name.split("."):
                    existing = target.get(part)
                    if existing is None:
                        target[part] = {}
                        existing = target[part]
                    if not isinstance(existing, dict):
                        raise ConfigError("Invalid TOML section nesting on line {0}.".format(line_number))
                    target = existing
                current = target
                continue
            if "=" not in line:
                raise ConfigError("Invalid TOML assignment on line {0}.".format(line_number))
            key, raw_value = line.split("=", 1)
            key = key.strip()
            if not key:
                raise ConfigError("Empty TOML key on line {0}.".format(line_number))
            current[key] = parse_toml_value(raw_value)
    return data


def deep_merge(base: Dict[str, Any], overlay: Dict[str, Any]) -> Dict[str, Any]:
    merged = dict(base)
    for key, value in overlay.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def read_state(config: Dict[str, Any]) -> Dict[str, Any]:
    path = Path(config["state_file"]).expanduser()
    if not path.exists():
        return {}
    try:
        with path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def write_state(config: Dict[str, Any], state: Dict[str, Any]) -> None:
    path = Path(config["state_file"]).expanduser()
    ensure_private_file(path)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(state, handle, indent=2, sort_keys=True)
    os.chmod(path, 0o600)


def log_message(config: Dict[str, Any], message: str) -> None:
    log_path = Path(config["log_file"]).expanduser()
    ensure_private_file(log_path)
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    with log_path.open("a", encoding="utf-8") as handle:
        handle.write("[{0}] {1}\n".format(timestamp, message))
    os.chmod(log_path, 0o600)


def env_value(key: str) -> Optional[str]:
    return os.environ.get(ENV_PREFIX + key.upper())


def parse_env_scalar(raw: str) -> Any:
    lowered = raw.strip().lower()
    if lowered in {"true", "false"}:
        return lowered == "true"
    if re.fullmatch(r"-?\d+", raw.strip()):
        return int(raw.strip())
    if re.fullmatch(r"-?\d+\.\d+", raw.strip()):
        return float(raw.strip())
    if "," in raw:
        return [item.strip() for item in raw.split(",") if item.strip()]
    return raw


def env_overrides() -> Dict[str, Any]:
    overrides: Dict[str, Any] = {}
    for key in DEFAULT_CONFIG:
        raw = env_value(key)
        if raw is not None:
            overrides[key] = parse_env_scalar(raw)
    return overrides


def normalize_config(config: Dict[str, Any], explicit_keys: Optional[Iterable[str]] = None) -> Dict[str, Any]:
    normalized = deep_merge(DEFAULT_CONFIG, config)
    explicit = set(explicit_keys or [])

    state_dir = Path(str(normalized["state_dir"])).expanduser()
    if "state_dir" in explicit and "state_file" not in explicit:
        normalized["state_file"] = str(state_dir / "state.json")
    if "state_dir" in explicit and "log_file" not in explicit:
        normalized["log_file"] = str(state_dir / "scruff.log")

    normalized["state_dir"] = str(state_dir)
    normalized["state_file"] = str(Path(str(normalized["state_file"])).expanduser())
    normalized["log_file"] = str(Path(str(normalized["log_file"])).expanduser())

    for key in ("disk_mounts", "tmp_dirs", "tmp_watch_patterns", "known_ports", "known_large_owners"):
        value = normalized.get(key, [])
        if not isinstance(value, list):
            raise ConfigError("Config field '{0}' must be a list.".format(key))
        normalized[key] = value

    service_checks = normalized.get("service_checks", {})
    if not isinstance(service_checks, dict):
        raise ConfigError("Config field 'service_checks' must be an object/table.")

    numeric_fields = [
        "disk_growl_percent",
        "disk_bark_percent",
        "ssh_window_minutes",
        "ssh_growl_threshold",
        "ssh_bark_threshold",
        "tmp_max_depth",
        "tmp_large_file_mb",
        "tmp_old_file_days",
        "process_memory_bark_percent",
        "zombie_report_limit",
        "command_timeout_seconds",
    ]
    for field_name in numeric_fields:
        try:
            normalized[field_name] = float(normalized[field_name]) if field_name == "process_memory_bark_percent" else int(normalized[field_name])
        except Exception as exc:
            raise ConfigError("Config field '{0}' must be numeric.".format(field_name)) from exc

    normalized["remember_ports"] = bool(normalized.get("remember_ports", True))
    normalized["known_ports"] = sorted({int(port) for port in normalized["known_ports"]})
    normalized["known_large_owners"] = [str(owner) for owner in normalized["known_large_owners"]]
    normalized["disk_mounts"] = [str(mount) for mount in normalized["disk_mounts"]]
    normalized["tmp_dirs"] = [str(path) for path in normalized["tmp_dirs"]]
    normalized["tmp_watch_patterns"] = [str(pattern) for pattern in normalized["tmp_watch_patterns"]]
    normalized["service_checks"] = {str(name): str(command) for name, command in service_checks.items()}
    return normalized


def explicit_config_keys(config: Any, prefix: str = "") -> List[str]:
    keys: List[str] = []
    if not isinstance(config, dict):
        return keys
    for key, value in config.items():
        full_key = prefix + str(key)
        keys.append(full_key)
        if isinstance(value, dict):
            keys.extend(explicit_config_keys(value, full_key + "."))
    return keys


def load_config(config_path: Optional[str] = None) -> Dict[str, Any]:
    config_data: Dict[str, Any] = {}
    if config_path:
        path = Path(config_path).expanduser()
        if not path.exists():
            raise ConfigError("Config file not found: {0}".format(path))
        suffixes = [suffix.lower() for suffix in path.suffixes]
        if suffixes and suffixes[-1] == ".json":
            config_data = load_json(path)
        elif any(suffix in {".toml", ".conf"} for suffix in suffixes):
            config_data = load_toml(path)
        else:
            raise ConfigError("Unsupported config format. Use .json, .toml, or .conf")
    overrides = env_overrides()
    merged = deep_merge(config_data, overrides)
    explicit = set(explicit_config_keys(config_data)) | set(overrides.keys())
    return normalize_config(merged, explicit_keys=explicit)


def sniff_disk(config: Dict[str, Any]) -> List[Finding]:
    findings: List[Finding] = []
    growl_at = config["disk_growl_percent"]
    bark_at = config["disk_bark_percent"]
    for mount in config["disk_mounts"]:
        mount_path = Path(mount)
        if not mount_path.exists() or not mount_path.is_dir():
            findings.append(Finding("alert", "disk", "Configured disk mount {0} does not exist or is not a directory. Scruff can't sniff that bowl.".format(mount)))
            continue
        try:
            usage = shutil.disk_usage(mount)
            percent = round((usage.used / usage.total) * 100)
        except Exception as exc:
            findings.append(Finding("alert", "disk", "Could not inspect disk mount {0} ({1}).".format(mount, exc)))
            continue
        if percent >= bark_at:
            findings.append(Finding("bark", "disk", "Disk at {0} is {1}% full. Bowl's nearly overflowing.".format(mount, percent)))
        elif percent >= growl_at:
            findings.append(Finding("growl", "disk", "Disk at {0} is {1}% full. Getting a bit cramped.".format(mount, percent)))
    return findings


def parse_syslog_timestamp(line: str, now: datetime) -> Optional[datetime]:
    match = SYSLOG_TIMESTAMP_RE.match(line)
    if not match:
        return None
    months = {
        "Jan": 1,
        "Feb": 2,
        "Mar": 3,
        "Apr": 4,
        "May": 5,
        "Jun": 6,
        "Jul": 7,
        "Aug": 8,
        "Sep": 9,
        "Oct": 10,
        "Nov": 11,
        "Dec": 12,
    }
    month = months[match.group("month")]
    day = int(match.group("day"))
    hour = int(match.group("hour"))
    minute = int(match.group("minute"))
    second = int(match.group("second"))
    year = now.year
    try:
        stamp = datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
    except ValueError:
        return None
    if stamp - now > timedelta(days=1):
        try:
            stamp = datetime(year - 1, month, day, hour, minute, second, tzinfo=timezone.utc)
        except ValueError:
            return None
    return stamp


def collect_ssh_lines(config: Dict[str, Any]) -> Tuple[List[str], List[Finding]]:
    timeout = config["command_timeout_seconds"]
    window = str(config["ssh_window_minutes"]) + " minutes ago"
    findings: List[Finding] = []
    now = datetime.now(timezone.utc)
    journalctl_path = shutil.which("journalctl")

    if journalctl_path:
        commands = [
            [journalctl_path, "--since", window, "--no-pager", "-u", "ssh.service"],
            [journalctl_path, "--since", window, "--no-pager", "-u", "sshd.service"],
            [journalctl_path, "--since", window, "--no-pager", "_COMM=sshd"],
        ]
        lines: List[str] = []
        permission_denied = False
        for command in commands:
            output, returncode = run_command(command, timeout=timeout)
            if returncode not in {0, 1}:
                stderr_hint = " ".join(command[1:])
                if returncode == -1:
                    findings.append(Finding("growl", "ssh", "Couldn't run journalctl for SSH logs ({0}). Scruff's ears are only half-open.".format(stderr_hint)))
                    break
            if output:
                lines.extend(output.splitlines())
                if "permission denied" in output.lower() or "not permitted" in output.lower():
                    permission_denied = True
        if lines:
            if permission_denied:
                findings.append(Finding("growl", "ssh", "SSH journal output looked permission-limited. Scruff may only have part of the trail."))
            return lines, findings
    else:
        findings.append(Finding("growl", "ssh", "journalctl is not installed, so Scruff is sniffing plain auth logs instead."))

    cutoff = now - timedelta(minutes=int(config["ssh_window_minutes"]))
    auth_lines: List[str] = []
    readable_log_found = False
    log_paths = [Path("/var/log/auth.log"), Path("/var/log/secure")]
    for path in log_paths:
        if not path.exists():
            continue
        try:
            raw_lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()[-2000:]
            readable_log_found = True
        except PermissionError:
            findings.append(Finding("alert", "ssh", "Cannot read {0}. Run Scruff with more privileges for full SSH visibility.".format(path)))
            continue
        except Exception as exc:
            findings.append(Finding("growl", "ssh", "Couldn't read {0} ({1}).".format(path, exc)))
            continue

        for line in raw_lines:
            stamp = parse_syslog_timestamp(line, now)
            if stamp is None or stamp >= cutoff:
                auth_lines.append(line)

    if auth_lines:
        return auth_lines, findings
    if not readable_log_found:
        findings.append(Finding("alert", "ssh", "No readable SSH logs found. Scruff can't tell who's been rattling the gate."))
    return [], findings


def sniff_ssh(config: Dict[str, Any]) -> List[Finding]:
    lines, findings = collect_ssh_lines(config)
    count = 0
    for line in lines:
        lowered = line.lower()
        if "failed password" in lowered or "invalid user" in lowered or "authentication failure" in lowered:
            count += 1

    if count >= config["ssh_bark_threshold"]:
        findings.append(Finding("bark", "ssh", "{0} failed SSH attempts in the last {1} minutes. Someone keeps rattling the gate.".format(count, config["ssh_window_minutes"])))
    elif count >= config["ssh_growl_threshold"]:
        findings.append(Finding("growl", "ssh", "{0} failed SSH attempts in the last {1} minutes. Scruff is watching the fence.".format(count, config["ssh_window_minutes"])))
    return findings


def walk_tmp_files(tmp_dir: str, max_depth: int) -> Iterable[Path]:
    root = Path(tmp_dir)
    if not root.exists() or not root.is_dir():
        return []
    root_depth = len(root.parts)
    paths: List[Path] = []
    for current_root, dirnames, filenames in os.walk(root):
        current = Path(current_root)
        depth = len(current.parts) - root_depth
        if depth >= max_depth:
            dirnames[:] = []
        for filename in filenames:
            paths.append(current / filename)
    return paths


def sniff_tmp(config: Dict[str, Any]) -> List[Finding]:
    findings: List[Finding] = []
    size_limit = int(config["tmp_large_file_mb"] * 1024 * 1024)
    age_limit_seconds = int(config["tmp_old_file_days"] * 86400)
    now = datetime.now(timezone.utc).timestamp()
    known_owners = set(config["known_large_owners"])
    watch_patterns = [re.compile(pattern) for pattern in config["tmp_watch_patterns"]]

    for tmp_dir in config["tmp_dirs"]:
        for path in walk_tmp_files(tmp_dir, config["tmp_max_depth"]):
            try:
                stat = path.stat()
            except Exception:
                continue

            if stat.st_size >= size_limit:
                owner_name = str(stat.st_uid)
                try:
                    import pwd  # Unix only, available on Linux

                    owner_name = pwd.getpwuid(stat.st_uid).pw_name
                except Exception:
                    pass
                if owner_name not in known_owners:
                    size_mb = stat.st_size // (1024 * 1024)
                    findings.append(Finding("alert", "tmp", "Large file in temporary space: {0} ({1} MB, owner: {2}).".format(path, size_mb, owner_name)))

            file_age = now - stat.st_mtime
            if file_age >= age_limit_seconds:
                matched = any(pattern.search(path.name) or pattern.search(str(path)) for pattern in watch_patterns)
                if matched:
                    days_old = int(file_age // 86400)
                    findings.append(Finding("alert", "tmp", "Old watched file still lying around: {0} ({1} days old).".format(path, days_old)))
    return findings


def current_listening_ports(config: Dict[str, Any]) -> Tuple[List[int], List[Finding]]:
    timeout = config["command_timeout_seconds"]
    findings: List[Finding] = []
    ss_path = shutil.which("ss")
    if not ss_path:
        findings.append(Finding("alert", "ports", "The 'ss' tool is missing, so Scruff couldn't inspect listening ports."))
        return [], findings

    output, returncode = run_command([ss_path, "-tulnH"], timeout=timeout)
    if returncode == -1:
        findings.append(Finding("growl", "ports", "Scruff couldn't run 'ss' to inspect ports."))
        return [], findings

    ports = set()
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        local_address = parts[4]
        port_text = local_address.rsplit(":", 1)[-1]
        if port_text == "*":
            continue
        try:
            ports.add(int(port_text))
        except ValueError:
            continue
    return sorted(ports), findings


def sniff_ports(config: Dict[str, Any], state: Dict[str, Any]) -> List[Finding]:
    current_ports, findings = current_listening_ports(config)
    if not current_ports and findings:
        return findings
    baseline_ports = set(config["known_ports"]) | set(state.get("known_ports", []))
    unexpected = sorted(set(current_ports) - baseline_ports)
    if unexpected:
        findings.append(Finding("alert", "ports", "Listening on new port(s): {0}. Scruff doesn't recognise these pawprints yet.".format(", ".join(str(port) for port in unexpected))))
    if config["remember_ports"]:
        state["known_ports"] = sorted(set(current_ports) | baseline_ports)
    return findings


def sniff_processes(config: Dict[str, Any]) -> List[Finding]:
    findings: List[Finding] = []
    timeout = config["command_timeout_seconds"]
    ps_path = shutil.which("ps")
    if not ps_path:
        return [Finding("alert", "processes", "The 'ps' tool is missing, so Scruff couldn't inspect processes.")]

    ps_output, returncode = run_command([ps_path, "-eo", "stat=,pmem=,args="], timeout=timeout)
    if returncode == -1:
        return [Finding("growl", "processes", "Scruff couldn't run 'ps' to inspect processes.")]

    zombies: List[str] = []
    hogs: List[Tuple[str, float]] = []
    for line in ps_output.splitlines():
        parts = line.split(None, 2)
        if len(parts) != 3:
            continue
        stat, pmem_text, command = parts
        command = command.strip() or "<unknown>"
        if "Z" in stat:
            zombies.append(command)
        try:
            pmem = float(pmem_text)
        except ValueError:
            continue
        if pmem >= config["process_memory_bark_percent"]:
            hogs.append((command, pmem))

    if zombies:
        preview = ", ".join(zombies[: config["zombie_report_limit"]])
        findings.append(Finding("growl", "processes", "{0} zombie process(es) shambling about: {1}".format(len(zombies), preview)))
    for command, percent in hogs:
        findings.append(Finding("bark", "processes", "Memory hog detected: {0} using {1:.1f}% of RAM.".format(command, percent)))
    return findings


def sniff_services(config: Dict[str, Any]) -> List[Finding]:
    findings: List[Finding] = []
    timeout = config["command_timeout_seconds"]
    for name, command in config["service_checks"].items():
        try:
            result = subprocess.run(command, shell=True, text=True, capture_output=True, timeout=timeout, check=False)
            if result.returncode != 0:
                stderr = result.stderr.strip()
                extra = " ({0})".format(stderr) if stderr else ""
                findings.append(Finding("alert", "service", "Custom service check '{0}' failed{1}.".format(name, extra)))
        except Exception as exc:
            findings.append(Finding("alert", "service", "Custom service check '{0}' could not be completed ({1}).".format(name, exc)))
    return findings


def patrol(config: Dict[str, Any]) -> List[Finding]:
    state = read_state(config)
    findings: List[Finding] = []
    checks = [
        sniff_disk,
        sniff_ssh,
        sniff_tmp,
        lambda cfg: sniff_ports(cfg, state),
        sniff_processes,
        sniff_services,
    ]

    for check in checks:
        try:
            findings.extend(check(config))
        except Exception as exc:
            log_message(config, "Scruff tripped during a patrol step: {0}".format(exc))

    state["last_patrol"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    state["last_findings_count"] = len(findings)
    state["patrols_total"] = int(state.get("patrols_total", 0)) + 1
    write_state(config, state)
    return findings


def severity_rank(severity: str) -> int:
    ranks = {"bark": 3, "growl": 2, "alert": 1}
    return ranks.get(severity, 0)


def exit_code_for(findings: Sequence[Finding]) -> int:
    if any(finding.severity == "bark" for finding in findings):
        return 2
    if findings:
        return 1
    return 0


def findings_to_json(findings: Sequence[Finding], config: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "status": "clear" if not findings else "findings",
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "finding_count": len(findings),
        "exit_code": exit_code_for(findings),
        "findings": [asdict(finding) for finding in findings],
        "state_file": config["state_file"],
        "log_file": config["log_file"],
    }


def format_report(findings: Sequence[Finding]) -> str:
    if not findings:
        return MOODS["happy"] + " All clear. Nothing to bark about."

    lines: List[str] = []
    for severity in ("bark", "growl", "alert"):
        bucket = [finding for finding in findings if finding.severity == severity]
        if not bucket:
            continue
        lines.append(MOODS[severity])
        icon = {"bark": "‼️", "growl": "⚠️", "alert": "👀"}[severity]
        for finding in bucket:
            lines.append("  {0} [{1}] {2}".format(icon, finding.check, finding.message))
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Scruff patrols a machine and reports what smells off.")
    parser.add_argument("--config", help="Path to a JSON or TOML config file.")
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON output.")
    parser.add_argument("--quiet", action="store_true", help="Only print output if Scruff found something.")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        config = load_config(args.config)
    except ConfigError as exc:
        print("Config error: {0}".format(exc), file=sys.stderr)
        return 3

    log_message(config, MOODS["sniffing"] + " Starting patrol...")
    findings = patrol(config)
    for finding in findings:
        log_message(config, "[{0}] [{1}] {2}".format(finding.severity, finding.check, finding.message))
    log_message(config, "Patrol complete: {0} finding(s)".format(len(findings)))

    if args.json:
        payload = findings_to_json(findings, config)
        if not args.quiet or findings:
            print(json.dumps(payload, indent=2))
    else:
        report = format_report(findings)
        if not args.quiet or findings:
            print(report)

    return exit_code_for(findings)


if __name__ == "__main__":
    sys.exit(main())
