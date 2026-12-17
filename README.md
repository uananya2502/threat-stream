# Threat Stream

Threat Stream scores endpoint, network and honeypot telemetry for a security operations dashboard. It brings three different log formats into the Unified Cybersecurity Event Schema (UCES), then ranks host and source-IP activity in 60-second windows.

[Open the live Threat Stream demo](https://threat-stream-demo.dewymound128.chatgpt.site/) to explore 11,454 scored windows from synthetic telemetry. The public dashboard works without signing in.

**Run it on your own computer.** Follow the [macOS and Windows quickstart](docs/QUICKSTART.md) to launch Kafka, Spark, and your private dashboard with Docker Compose. Click **Run safe test alert** to verify the pipeline with a synthetic event. The host sensor tracks local connection metadata under your device name.

A single sensor often sees only part of an incident. The project combines known indicators, behaviour rules, related events and deviations from a trained baseline so an analyst can see which signals raised a window's score. The college Big Data Analytics project is the starting point for this independent version.

## Features and stack

- **Ingestion and processing** use JSON Lines exports or Apache Kafka and PySpark Structured Streaming. Spark normalizes the three source formats and can produce windowed Parquet feature reports.
- **Detection** applies source-aware rules, five-minute behavioural and cross-source correlation, and abuse.ch ThreatFox IOC matches. The matching engine treats indicators and captured commands as data.
- **Scoring** uses scikit-learn Isolation Forest and a range guard. A held-out normal slice calibrates anomaly scores. The original weighted noisy-OR combines rules and IOC matches, anomaly, correlation and honeypot contact.
- **Storage and dashboard** use SQLite, Flask and a responsive HTML dashboard. The dashboard shows scored windows, alerts, signal timelines, network and endpoint activity, and per-entity evidence.

## Architecture

```mermaid
flowchart LR
    W["Windows Security / Winlogbeat"] --> K["Local Kafka"]
    N["Suricata EVE"] --> K
    H["Cowrie JSONL"] --> K
    K --> S["Spark Structured Streaming"]
    E["Raw JSONL exports"] --> B["Spark batch normalization"]
    S --> U["Validated UCES events"]
    B --> U
    R["Existing UCES JSONL / synthetic demo"] --> U
    U --> D["Rules, ThreatFox, correlation"]
    U --> M["60-second features and Isolation Forest"]
    U --> P["Optional Spark Parquet reports"]
    M --> F["Noisy-OR fusion"]
    D --> F
    F --> Q["SQLite"]
    Q --> A["Flask API and dashboard"]
```

Spark checkpoints track Kafka progress. A SQLite transaction persists open-window context and completed scores before the Spark microbatch returns. A retried batch deduplicates by UCES event ID and writes scores by entity and window start. Event-time watermarks allow 90 seconds of lateness by default. Events that arrive after a window closes do not revise that window. The continuous worker closes the last observed windows after 120 seconds without new data by default.

Raw telemetry remains on the operator's machine. A cloud demo image generates its synthetic dataset during the build and ships a read-only score database with the dashboard.

## Layout

| Path | Contents |
| --- | --- |
| `threat_stream/ingestion/` | JSONL input validation, topic names and synthetic telemetry |
| `threat_stream/processing/` | Spark schema mappings, Kafka checkpoints and feature aggregations |
| `threat_stream/detection/` | Rules, IOC lookup, correlation, JSON configuration and dated feed |
| `threat_stream/scoring/` | Models, training and evidence fusion |
| `threat_stream/web/` | Read-only API, dashboard and frontend assets |
| `threat_stream/storage.py` | SQLite schema and transaction helpers |
| `tests/`, `tools/` | Regression tests, evaluations and optional feed refresh |
| `deploy/`, `Dockerfile` | Loopback Kafka and Cloud Run deployment |
| `docs/` | Original project audit and migration instructions |

## Run the native Python demo

Use Python 3.13 (tested) and a terminal in the project root. For Windows PowerShell, activate a virtual environment with `.venv\Scripts\Activate.ps1`.

```sh
python3.13 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m threat_stream demo --export
python -m threat_stream serve
```

Open [the local dashboard](http://127.0.0.1:8000). The demo trains fresh models on deterministic synthetic baseline events, scores synthetic scenarios and saves results in `.local/demo/demo.sqlite`. The optional `--export` also writes the model, baseline UCES JSONL and separate raw sensor exports. Training uses a time split so the detected scenarios are outside the training slice.

Use the **Alert level**, **Entity** and UTC date filters to inspect windows. Open a window's evidence to see its four contributing signal scores. Click an entity to filter the dashboard, and select **Refresh data** after another stream batch has closed. **Ctrl+C** stops the development server. Start the same command again to read the existing results.

## Process your own logs

Use data collected on systems you own or are authorized to monitor. Input is one JSON object per line. These are the expected sources and entity keys.

| Input | Expected payload | Entity |
| --- | --- | --- |
| `endpoint` | Winlogbeat Windows Security events with `@timestamp`, `winlog.event_id` and `winlog.event_data` | Windows hostname |
| `network` | Suricata EVE records with `timestamp`, `event_type` and traffic fields | Source IP |
| `honeypot` | Cowrie records with `timestamp`, `eventid` and session fields | Source IP |
| UCES | Flat JSON with `source`, `event_type`, `event_time` and the relevant entity fields | Hostname or source IP |

Install **Java 17+** and the streaming requirements for Spark. Spark's first Kafka run also resolves the version-matched connector from Maven Central.

```sh
python -m pip install -r requirements-stream.txt
python -m threat_stream normalize network eve.json .local/normalized-network
python -m threat_stream features .local/demo/baseline.jsonl .local/feature-report \
  --model .local/demo/model.joblib
```

Spark writes `part-*.txt` and `_SUCCESS` under the normalization output directory. To build a baseline spanning sources, normalize each source to its own directory and concatenate their text parts. Supply a benign baseline containing both network and endpoint activity. Choose a calibration interval after the training interval from that baseline.

```sh
cat .local/normalized-*/part-*.txt > .local/baseline.jsonl
python -m threat_stream train .local/baseline.jsonl \
  --calibration-start 2026-10-29 --calibration-end 2026-10-30 --output .local/model.joblib
python -m threat_stream replay .local/demo/demo-events.jsonl --model .local/demo/model.joblib
python -m threat_stream serve --database .local/replay.sqlite
```

Replace the example calibration dates with boundaries in your baseline. Training uses rows before the start date. Calibration includes the start and excludes the end. Retrain on the actual monitored environment before interpreting alert volumes. A Joblib model is a trusted local executable artifact. Use a bundle generated by your own training command in the same environment.

### Run Kafka locally

Install Docker with Compose v2, or use a locally installed Apache Kafka broker. Compose exposes Kafka only on loopback, persists broker data and disables automatic topic creation. Run these commands after creating the demo model.

```sh
docker compose -f deploy/compose.yaml up -d --wait
for topic in endpoint-events network-events cowrie-events; do
  docker compose -f deploy/compose.yaml exec kafka /opt/kafka/bin/kafka-topics.sh \
    --bootstrap-server localhost:9092 --create --if-not-exists \
    --partitions 1 --replication-factor 1 --topic "$topic"
done
```

Run the worker and dashboard in separate terminals.

```sh
python -m threat_stream stream --model .local/demo/model.joblib
python -m threat_stream serve --database .local/stream.sqlite
```

Publish approved JSONL exports with `python -m threat_stream send endpoint path/to/winlogbeat.jsonl`, replacing `endpoint` with `network` or `honeypot` for those formats. For a small streaming demo using generated telemetry, take a few dozen rows from each exported sensor file.

```sh
for source in endpoint network honeypot; do
  head -n 40 ".local/demo/$source.jsonl" > ".local/demo/kafka-$source.jsonl"
  python -m threat_stream send "$source" ".local/demo/kafka-$source.jsonl"
done
```

For large historical backfills with interleaved dates across topics, use batch normalization and replay. Use `stream --once` for finite Kafka input and a final flush.

**Ctrl+C** stops a foreground worker. Check its output for accepted events and completed window counts. Restart with the same database and checkpoint. Run `docker compose -f deploy/compose.yaml down` to stop the broker and retain its data volume. Keep the Kafka volume, Spark checkpoint and SQLite file together when resuming a stream.

### Monitor Macs and view each computer

Start Kafka, create the three topics, and generate the demo model as above. Use a fresh checkpoint and database for live collection to keep demo offsets and scores separate. Run these in separate terminals with the virtual environment activated.

```sh
python -m threat_stream stream --model .local/demo/model.joblib \
  --checkpoint .local/macos-checkpoint --database .local/macos.sqlite --idle-seconds 30
```

```sh
python -m threat_stream collect-macos --host my-mac
```

```sh
python -m threat_stream serve --database .local/macos.sqlite
```

Open [the local dashboard](http://127.0.0.1:8000/) and select a device under **Computer**. The list includes devices as scored windows arrive, and the stream dashboard refreshes every 10 seconds. Use a unique host label for each Mac. The collector watches selected Gatekeeper blocks, XProtect malware verdicts, and failed SSH or sudo authentication messages available in macOS Unified Log. It sends the category, process, device label, and timestamp without forwarding the log message. Availability varies by macOS version and log permissions. Mac verdicts use detection rules. The Windows process model remains calibrated for its original input.

For live collection from several Macs, point each collector at an authorized, privately reachable Kafka TLS listener. Run the scoring worker on the machine that can reach the same broker and topics. The supplied Compose listener is for same-machine use. Configure a TLS listener with client authentication separately for remote devices, leaving any plaintext listener on loopback.

```sh
python -m threat_stream collect-macos --host laptop-02 --broker kafka.example.internal:9093 \
  --tls-ca /path/to/ca.pem --tls-cert /path/to/device.pem --tls-key /path/to/device.key
```

Windows endpoint logs retain their existing Winlogbeat format and use the log's computer name for the same **Computer** filter.

### Download a Mac network sensor

Build a [standalone macOS sensor package](deploy/macos-sensor/README.md) for each Mac you own or are authorized to monitor. Follow the package README to install its Kafka client and give the device a unique label. The package contains only the collectors and their Kafka dependency.

```sh
python -m tools.build_macos_sensor
```

On the Mac running the local demo, start network collection with the same label as the security collector.

```sh
python -m threat_stream collect-macos-network --host my-mac
```

The sensor observes external TCP and UDP sockets visible at each sample and sends remote IPs and ports, app names when available, and byte counts. The local dashboard's **Computer** filter scopes both scored windows and recent device connections. The socket samples contribute known-indicator matches and activity counts. The Suricata anomaly baseline continues to score its original event format. Short-lived sockets can fall between samples. Packet contents and raw macOS security messages stay on the monitored device.

For a separate Mac, use the packaged sensor with an operator-provided private Kafka address and a client certificate. The existing loopback-only Compose broker is suitable for running the sensor and pipeline on the same Mac.

### Configuration

| Setting | Effect |
| --- | --- |
| `--model PATH`, `--config PATH` | Trusted trained model and per-source detection settings |
| `--broker`, `--checkpoint`, `--database` | Default stream addresses and state are `localhost:9092`, `.local/checkpoint` and `.local/stream.sqlite` |
| `--lateness`, `--idle-seconds`, `--max-offsets` | Event-time grace period, idle flush and maximum Kafka offsets per microbatch |
| `SPARK_MASTER`, `SPARK_KAFKA_JARS` | Optional Spark master and comma-separated local connector JAR paths for offline environments |
| `THREAT_STREAM_DB`, `PORT` | Database and HTTP port for the production web server |
| `THREATFOX_AUTH_KEY` | Optional abuse.ch key, read only by `python -m tools.refresh_iocs` |

The bundled ThreatFox CSV was fetched on **20 September 2026**. Use refreshed indicators for ongoing monitoring. `python -m tools.refresh_iocs` downloads to `.local/threatfox.csv`. To use it, copy the detection JSON into `.local`, set its `ioc_csv` to `threatfox.csv`, and supply `--config .local/detection.json`. The detector resolves the CSV relative to that configuration. Supply your own key through the environment and keep it out of Git. The feed and refresh interface are provided by abuse.ch. [ThreatFox API and terms](https://threatfox.abuse.ch/api/)

## HTTP API

| Method and path | Response |
| --- | --- |
| `GET /` | Dashboard |
| `GET /healthz` | HTTP 200 when SQLite results can be opened, or 503 while results are unavailable |
| `GET /api/overview` | Scored-window totals, severity distribution, time-series, leading entities and up to 30 rows, ordered by threat score |

The overview accepts `from` and `to` as inclusive UTC dates (YYYY-MM-DD), `level` as a displayed alert level `entity` as a case-insensitive substring, and `host` as an exact endpoint computer label. Invalid filters return 400. API results include entity and feature names, so restrict real-results access to the authorized operator.

## Deploy and monitor

See the [Cloud Run runbook](docs/DEPLOY.md) for account-scoped commands, IAM, health probes, logs and redeployment. Cloud Run hosts a read-only synthetic showcase with zero minimum instances. This cloud profile leaves continuous Kafka and Spark processing on your machine. The dashboard container can also run on a machine you already own.

## Testing

```sh
python -m unittest discover -s tests
python -m tools.evaluation.benchmark_latency --help
python -m tools.evaluation.evaluate_detection_quality
python -m tools.evaluation.evaluate_behavioural_rules
python -m tools.evaluation.evaluate_model
```

Spark-specific checks require the streaming dependencies and Java. Use the Kafka instructions to verify ingestion against an actual broker. Evaluation metrics describe the supplied fixtures or the dated ThreatFox indicator dataset. The synthetic demo is suitable for verifying pipeline behaviour.

## Troubleshooting and future work

- **Dashboard returns 503.** Start or rerun a scoring command. Check `--database` against the printed output path.
- **Kafka reports an unknown topic.** Check all three topics exist and that Spark and the publisher use the same broker. Read the worker and broker logs.
- **Java gateway or connector fails.** Confirm `java -version`, Java 17+, and Maven access on the initial streaming run. Make sure the connector version matches PySpark.
- **No recent windows.** Check the timestamps and UTC date filters. Continuous ingestion closes windows as event time advances or after the idle interval.
- **Alert counts increase on a new machine.** Retrain the baseline with telemetry from the intended environment and review the calibration interval.
- Future improvements include analytical validation on independently labelled datasets, retention for old scored windows, and a managed private ingestion profile when continuous cloud processing is required.

See the [original project audit](docs/AUDIT.md) for provenance, initial verification and the migration decision.
