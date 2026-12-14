# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""Checks on the host names, users and SSH options read from a targets file (v0.34.1).

A value read from a file ends up as an argument of `ssh`. Without a check, a host written as
`-oProxyCommand=...` is read by `ssh` as an option, and `ProxyCommand` runs a command on the
collector. So every host is a DNS name or an IP address, every user an account name, and the SSH
options of a targets file come from an allowlist: nothing that runs a local command, reads another
configuration file or forwards ports.
"""

from __future__ import annotations

import ipaddress
import re

_LABEL = r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
HOSTNAME = re.compile(rf"{_LABEL}(?:\.{_LABEL})*\.?")
USER = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.@\\-]{0,63}")
# A network range for OpenVAS: an address, a CIDR, a last-octet range (192.0.2.1-20) or a name.
SCAN_RANGE = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}-\d{1,3}")

# `-o` keys a targets file may set: connection behaviour, host keys and algorithms only.
SSH_OPTION_KEYS = frozenset(
    k.lower()
    for k in (
        "AddressFamily",
        "BatchMode",
        "CheckHostIP",
        "Ciphers",
        "ConnectionAttempts",
        "ConnectTimeout",
        "GlobalKnownHostsFile",
        "HostKeyAlgorithms",
        "HostKeyAlias",
        "IdentitiesOnly",
        "KbdInteractiveAuthentication",
        "KexAlgorithms",
        "LogLevel",
        "MACs",
        "PasswordAuthentication",
        "Port",
        "PreferredAuthentications",
        "ProxyJump",
        "PubkeyAcceptedAlgorithms",
        "PubkeyAcceptedKeyTypes",
        "PubkeyAuthentication",
        "ServerAliveCountMax",
        "ServerAliveInterval",
        "StrictHostKeyChecking",
        "UpdateHostKeys",
        "UserKnownHostsFile",
        "VerifyHostKeyDNS",
    )
)
# Options that take no value, and the ones whose value is checked as a port.
SSH_FLAGS = frozenset({"-4", "-6", "-q", "-T"})


class TargetError(ValueError):
    """A value of a targets file that must not reach a command line."""


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def check_host(value: object, where: str) -> str:
    """A DNS name or an IP address, never an option."""
    host = str(value or "").strip()
    if not host:
        raise TargetError(f"{where}: host is empty")
    if host.startswith("-") or not (is_ip(host) or HOSTNAME.fullmatch(host)):
        raise TargetError(f"{where}: host {host!r} is not a DNS name or an IP address")
    return host


def check_user(value: object, where: str) -> str:
    user = str(value or "").strip()
    if not USER.fullmatch(user):
        raise TargetError(f"{where}: user {user!r} is not an account name")
    return user


def check_scan_host(value: object, where: str) -> str:
    """An address, network, last-octet range or name for OpenVAS."""
    host = str(value or "").strip()
    if not host or host.startswith("-"):
        raise TargetError(f"{where}: host {host!r} is not an address, a network, a range or a name")
    try:
        ipaddress.ip_network(host, strict=False)
        return host
    except ValueError:
        pass
    if SCAN_RANGE.fullmatch(host) or HOSTNAME.fullmatch(host):
        return host
    raise TargetError(f"{where}: host {host!r} is not an address, a network, a range or a name")


def _check_jump(value: str, where: str) -> None:
    for hop in value.split(","):
        user, _, rest = hop.rpartition("@")
        host, _, port = rest.partition(":") if rest.count(":") == 1 else (rest, "", "")
        if user:
            check_user(user, where)
        check_host(host.strip("[]"), where)
        if port and not port.isdigit():
            raise TargetError(f"{where}: ProxyJump port {port!r} is not a number")


def check_ssh_options(options: list[object], where: str) -> list[str]:
    """The options of a targets file: `-o Key=Value` with an allowed key, `-p <port>`, `-4`, `-6`,
    `-q`, `-T`. Refused: anything else, `ProxyCommand`, `LocalCommand`, `PermitLocalCommand`,
    `Include`, `-F`, `-L`/`-R`/`-D` among them."""
    out: list[str] = []
    items = [str(o) for o in options]
    i = 0
    while i < len(items):
        opt = items[i]
        if opt in SSH_FLAGS:
            out.append(opt)
            i += 1
            continue
        if opt == "-p" or opt.startswith("-p"):
            port = opt[2:] or (items[i + 1] if i + 1 < len(items) else "")
            if not port.isdigit() or not 0 < int(port) < 65536:
                raise TargetError(f"{where}: -p needs a port number")
            out += ["-p", port]
            i += 1 if opt[2:] else 2
            continue
        if opt == "-o" or opt.startswith("-o"):
            spec = opt[2:] or (items[i + 1] if i + 1 < len(items) else "")
            key, sep, value = spec.partition("=")
            if not sep:
                key, _, value = spec.partition(" ")
            key = key.strip()
            if key.lower() not in SSH_OPTION_KEYS:
                raise TargetError(f"{where}: SSH option {key!r} is not allowed in a targets file")
            if value.strip().startswith("-") or "\n" in value:
                raise TargetError(f"{where}: SSH option {key} has a value that is not allowed")
            if key.lower() == "proxyjump":
                _check_jump(value.strip(), where)
            out += ["-o", f"{key}={value.strip()}"]
            i += 1 if opt[2:] else 2
            continue
        raise TargetError(f"{where}: SSH option {opt!r} is not allowed in a targets file")
    return out
