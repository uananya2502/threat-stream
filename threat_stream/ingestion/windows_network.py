"""Sample established TCP connections on the Windows host."""
import ipaddress
import json
import platform
import subprocess

from .records import canonical_ip

COMMAND = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$names = @{}
Get-Process -ErrorAction SilentlyContinue | ForEach-Object {
    $names[[int]$_.Id] = $_.ProcessName
}
$rows = @(Get-NetTCPConnection | Where-Object { $_.State -eq 'Established' } | ForEach-Object {
    [PSCustomObject]@{
        local_address = $_.LocalAddress
        local_port = $_.LocalPort
        remote_address = $_.RemoteAddress
        remote_port = $_.RemotePort
        process = $names[[int]$_.OwningProcess]
    }
})
ConvertTo-Json -InputObject $rows -Compress
"""


def connection_records(rows, host, timestamp):
    for row in rows:
        try:
            local = ipaddress.ip_address(row["local_address"].split("%", 1)[0])
            remote = ipaddress.ip_address(row["remote_address"].split("%", 1)[0])
            local_port, remote_port = int(row["local_port"]), int(row["remote_port"])
        except (AttributeError, KeyError, TypeError, ValueError):
            continue
        if (remote.is_loopback or remote.is_unspecified or local.is_loopback
                or (getattr(remote, "ipv4_mapped", None) and remote.ipv4_mapped.is_loopback)
                or min(local_port, remote_port) < 1 or max(local_port, remote_port) > 65535):
            continue
        yield {"device_network": {
            "timestamp": timestamp, "host": host, "process": str(row.get("process") or "")[:80] or None,
            "protocol": "tcp", "src_ip": canonical_ip(str(local)), "src_port": local_port,
            "dst_ip": canonical_ip(str(remote)), "dst_port": remote_port,
        }}


def sample(host, timestamp):
    if platform.system() != "Windows":
        raise ValueError("Windows TCP collection requires Windows")
    try:
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", COMMAND],
            capture_output=True, encoding="utf-8", timeout=25, check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise ValueError("Windows did not return TCP connection metadata in time") from error
    if result.returncode:
        raise ValueError("PowerShell could not read Windows TCP connections. Check Get-NetTCPConnection permissions")
    try:
        rows = json.loads(result.stdout)
    except ValueError as error:
        raise ValueError("PowerShell did not return a connection snapshot") from error
    if not isinstance(rows, list):
        raise ValueError("Expected a Windows TCP connection list")
    return connection_records([row for row in rows if isinstance(row, dict)], host, timestamp)
