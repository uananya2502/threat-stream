"""Send active Mac TCP and UDP socket metadata from nettop to Kafka."""
import csv
import json
import platform
import re
import subprocess
import time
from datetime import datetime, timezone

from .macos import broker_security, device_host
from .records import TOPICS, canonical_ip, utc_text

CONNECTION = re.compile(r"^(tcp|udp)[46]?\s+(\S+)\s*<->\s*(\S+)$", re.I)
PROCESS = re.compile(r"^(.*)\.[0-9]+$")


def endpoint(value):
    for separator in (".", ":"):
        address, _, port = value.rpartition(separator)
        if not port.isascii() or not port.isdecimal() or len(port) > 5 or int(port) > 65535:
            continue
        try:
            return canonical_ip(address.strip("[]").split("%", 1)[0]), int(port)
        except ValueError:
            continue
    return None


def read_sockets(lines):
    """Return visible connected sockets and cumulative counters for one sample."""
    reader = csv.reader(lines)
    header = next(reader, [])
    if "bytes_in" not in header or "bytes_out" not in header:
        raise ValueError("nettop did not return its byte-counter CSV header")
    incoming, outgoing = header.index("bytes_in"), header.index("bytes_out")
    sockets = {}
    owner = ""
    for row in reader:
        if len(row) <= max(incoming, outgoing):
            continue
        name = row[0].strip()
        if match := CONNECTION.fullmatch(name):
            protocol, local, remote = match.groups()
            source, destination = endpoint(local), endpoint(remote)
            if source is None or destination is None:
                continue
            try:
                received, sent = byte_count(row[incoming]), byte_count(row[outgoing])
            except ValueError:
                continue
            sockets[(owner, protocol.lower(), *source, *destination)] = received, sent
        else:
            owner = name if PROCESS.fullmatch(name) else ""
    return sockets


def byte_count(raw):
    value = int(raw.strip() or "0")
    if value < 0:
        raise ValueError("Expected a nonnegative cumulative byte count")
    return value


def socket_records(sockets, previous, host, timestamp):
    for socket_key, (received, sent) in sockets.items():
        owner, protocol, src_ip, src_port, dst_ip, dst_port = socket_key
        old_received, old_sent = previous.get(socket_key, (received, sent))
        process = PROCESS.fullmatch(owner)
        yield {"macos_network": {
            "timestamp": timestamp, "host": host, "process": process[1][:80] if process else None,
            "protocol": protocol, "src_ip": src_ip, "src_port": src_port, "dst_ip": dst_ip,
            "dst_port": dst_port, "bytes_in": max(0, received - old_received),
            "bytes_out": max(0, sent - old_sent),
        }}


def collect_network(args):
    operating_system = platform.system()
    if operating_system == "Windows":
        from .windows_network import sample as sample_windows
    elif operating_system != "Darwin":
        raise ValueError("The network collector supports macOS and Windows")
    host = device_host(args.host)
    security = broker_security(args.broker, args.tls_ca, args.tls_cert, args.tls_key)
    from kafka import KafkaProducer

    command = ["/usr/bin/nettop", "-L", "1", "-t", "external", "-x", "-n", "-J", "bytes_in,bytes_out"]
    previous = {}
    with KafkaProducer(bootstrap_servers=args.broker, acks="all", enable_idempotence=True, **security) as producer:
        if not producer.partitions_for(TOPICS["network"]):
            raise ValueError(f"Create the {TOPICS['network']} Kafka topic before collecting connections")
        protocols = "TCP" if operating_system == "Windows" else "TCP and UDP"
        print(f"Monitoring {protocols} socket metadata on {host} every {args.sample_seconds}s", flush=True)
        try:
            while True:
                timestamp = utc_text(datetime.now(timezone.utc))
                if operating_system == "Windows":
                    records = sample_windows(host, timestamp)
                else:
                    result = subprocess.run(command, capture_output=True, text=True, timeout=12, check=False)
                    if result.returncode:
                        raise ValueError(f"nettop could not read connection metadata (exit {result.returncode})")
                    sockets = read_sockets(result.stdout.splitlines())
                    records = socket_records(sockets, previous, host, timestamp)
                    previous = sockets
                deliveries = []
                for record in records:
                    payload = json.dumps(record, allow_nan=False).encode()
                    deliveries.append(producer.send(TOPICS["network"], payload, key=host.encode()))
                for delivery in deliveries:
                    delivery.get(timeout=30)
                print(f"{host}: sent {len(deliveries)} connected socket observations", flush=True)
                time.sleep(args.sample_seconds)
        except KeyboardInterrupt:
            pass
        except subprocess.TimeoutExpired as error:
            raise ValueError("nettop did not return a socket sample in time") from error
