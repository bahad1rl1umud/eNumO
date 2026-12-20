"""Startup check for external enumeration tools."""
from __future__ import annotations

import shutil

# Tools the pipeline can invoke. Grouped only for readability; the check treats
# every entry the same. Some (nikto, gobuster, feroxbuster) are not wired into
# a module yet - see README "Limitations".
CHECKED_TOOLS = [
    # phase 1
    "nmap",
    # http
    "whatweb", "ffuf", "gobuster", "feroxbuster", "nikto", "curl",
    # smb / windows
    "enum4linux-ng", "smbclient", "smbmap",
    # phase 3
    "searchsploit",
    # dns / rpc / snmp
    "dig", "snmpwalk", "onesixtyone", "showmount", "rpcinfo",
    # directory / identity
    "ldapsearch",
    # databases
    "redis-cli",
]

# Backwards-compatible alias.
REQUIRED_TOOLS = CHECKED_TOOLS


def check_tools() -> dict[str, bool]:
    """Return {tool_name: is_installed} without failing on missing tools."""
    return {t: shutil.which(t) is not None for t in CHECKED_TOOLS}


def missing_tools() -> list[str]:
    """Names of checked tools that are not on PATH, in CHECKED_TOOLS order."""
    return [t for t, ok in check_tools().items() if not ok]
