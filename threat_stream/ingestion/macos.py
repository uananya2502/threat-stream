"""Collect selected macOS security verdicts without forwarding raw log messages."""
import json
import platform
import re
import socket
from contextlib import suppress
from pathlib import PurePath
from subprocess import PIPE, Popen, TimeoutExpired
from urllib.parse import urlsplit

from .records import TOPICS, utc, utc_text

GATEKEEPER = "syspolicyd"
XPROTECT = ("XProtect", "XProtectService", "XProtectRemediator")
AUTH = ("sshd", "sudo")
PROCESSES = (GATEKEEPER, *XPROTECT, *AUTH)
GATEKEEPER_BLOCK = re.compile(r"\b(?:assessment|execution|launch|policy)\b.{0,100}\b(?:denied|blocked|rejected)\b|\bassessment denied\b", re.I)
MALWARE = re.compile(r"\b(?:malware (?:was )?detected|detected malware|malware found|malware remediated|successfully remediated malware)\b", re.I)
AUTH_FAILURE = re.compile(r"\b(?:failed password|authentication fail(?:ed|ure)|incorrect password attempts?)\b", re.I)
PREDICATE = " OR ".join(
    f'process == "{process}"' if process != "XProtectRemediator"
    else 'process BEGINSWITH "XProtectRemediator"'
    for process in PROCESSES
)


def security_record(entry: dict, host: str) -> dict | None:
    """Return a minimal endpoint record for an observed security verdict."""
    timestamp = entry.get("timestamp")
    message = entry.get("eventMessage")
    process_path = entry.get("processImagePath") or entry.get("process")
    if not all(isinstance(value, str) and value for value in (timestamp, message, process_path)):
        return None

    process = PurePath(process_path).name
    if process == GATEKEEPER and GATEKEEPER_BLOCK.search(message):
        category = "gatekeeper_block"
    elif (process in XPROTECT or process.startswith("XProtectRemediator")) and MALWARE.search(message):
        category = "malware_detected"
    elif process in AUTH and AUTH_FAILURE.search(message):
        category = "authentication_failed"
    else:
        return None

    try:
        observed = utc_text(utc(timestamp))
    except ValueError:
        return None
    # A thread and process identifier disambiguate simultaneous log events.
    identity = "|".join(str(entry.get(field, "")) for field in ("processID", "threadID", "machTimestamp"))
    return {"macos": {"host": host, "timestamp": observed, "process": process,
                      "category": category, "record_id": identity}}


def broker_security(broker: str, ca=None, certificate=None, key=None) -> dict:
    if all((ca, certificate, key)):
        return {"security_protocol": "SSL", "ssl_cafile": ca, "ssl_certfile": certificate,
                "ssl_keyfile": key, "ssl_check_hostname": True}
    if any((ca, certificate, key)):
        raise ValueError("Supply --tls-ca, --tls-cert and --tls-key together")
    if any(urlsplit("//" + address.strip()).hostname not in {"localhost", "127.0.0.1", "::1"}
           for address in broker.split(",")):
        raise ValueError("A remote broker requires client TLS (--tls-ca, --tls-cert and --tls-key)")
    return {}


def device_host(label=None):
    host = (label or socket.gethostname()).strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,119}", host):
        raise ValueError("Use --host with a unique label containing letters, digits, dots, underscores or hyphens")
    return host


def collect(args):
    if platform.system() != "Darwin":
        raise ValueError("macOS Unified Log collection requires macOS")
    host = device_host(args.host)
    security = broker_security(args.broker, args.tls_ca, args.tls_cert, args.tls_key)
    from kafka import KafkaProducer

    with KafkaProducer(bootstrap_servers=args.broker, acks="all", enable_idempotence=True, **security) as producer:
        if not producer.partitions_for(TOPICS["endpoint"]):
            raise ValueError(f"Create the {TOPICS['endpoint']} Kafka topic before collecting logs")
        command = ["/usr/bin/log", "stream", "--style", "ndjson", "--level", "info", "--predicate", PREDICATE]
        with Popen(command, stdout=PIPE, text=True, encoding="utf-8", errors="replace") as logs:
            print(f"Monitoring {host} for selected macOS security events", flush=True)
            try:
                for line in logs.stdout:
                    # log stream can print non-JSON startup notices.
                    try:
                        entry = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(entry, dict):
                        continue
                    if record := security_record(entry, host):
                        payload = json.dumps(record, allow_nan=False).encode("utf-8")
                        producer.send(TOPICS["endpoint"], payload, key=host.encode("utf-8")).get(timeout=30)
                        print(f"{host}: sent {record['macos']['category']}", flush=True)
                if logs.wait():
                    raise ValueError("macOS log stream exited with an error")
            except KeyboardInterrupt:
                pass
            finally:
                if logs.poll() is None:
                    with suppress(ProcessLookupError):
                        logs.terminate()
                    try:
                        logs.wait(timeout=3)
                    except TimeoutExpired:
                        logs.kill()
                        logs.wait()
