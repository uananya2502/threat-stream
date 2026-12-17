# Threat Stream macOS sensor

Run this sensor only on a Mac you own or are authorized to monitor. It reports external TCP and UDP sockets visible to macOS, including the app name when available, remote address and port, and bytes transferred between samples. The security mode reports selected Gatekeeper, XProtect, and authentication verdicts. Both modes run in the foreground.

## Install

From the extracted directory, use Python 3.13 and Terminal.

```sh
python3.13 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

## Run

Give each device a unique label. For a collector on the same Mac as Kafka, use its loopback port.

```sh
python -m threat_stream.ingestion.macos_agent network --host office-mac
```

For a second Mac, get the following from the Threat Stream operator: a private broker address, its CA certificate, and a client certificate and key issued for this device. The broker must require and verify client certificates. Keep the private key on the device.

```sh
python -m threat_stream.ingestion.macos_agent network --host laptop-02 \
  --broker kafka.example.internal:9093 --tls-ca /path/to/ca.pem \
  --tls-cert /path/to/device.pem --tls-key /path/to/device.key
```

Run the command again with `security` in place of `network` in a second terminal to include supported macOS security verdicts. Stop either mode with **Ctrl+C**. The operator can select your label in the local dashboard after Kafka and Spark receive the first samples.

Socket snapshots can miss brief connections between samples. The sensor sends socket metadata and selected security verdicts. Packet contents and raw Unified Log messages stay on the device.
