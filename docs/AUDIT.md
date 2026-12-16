# Original project audit and migration plan

Reviewed 16 December 2026. The input was an 81-file source snapshot. It had no Git database, commits, configured remote, root instructions, standalone license file or checked-in cloud credentials. That limits authorship attribution to the source and coursework materials. The coursework exports and original captures may identify contributors or machines. A private, byte-verified archive preserves all 81 originals and is excluded from Git. Preserve attribution for the original coursework and confirm redistribution rights before any public release.

## Baseline and failure points

- The original flow collected Windows process logs, Suricata EVE traffic and Cowrie logs. Kafka fed Spark normalization into the Unified Cybersecurity Event Schema (UCES). Spark also published 60-second feature summaries while the Python scorer independently recomputed those features. Static and behavioural rules, ThreatFox indicators, cross-source correlation and isolated normal-baseline models fed the final score.
- All **86 original detection tests passed** before changes. The legacy docs recorded previous replay and live demos. Those figures describe the old environment. Old network targets were inspected statically and were never contacted.
- Kafka settings pointed at a shared overlay address, and the Spark and scoring defaults diverged. A fresh Spark feature checkpoint could skip existing UCES traffic because it read from the latest offsets.
- The scorer auto-committed Kafka offsets while holding unfinished windows in memory. A restart could lose those windows. The Elasticsearch sink retried by deterministic ID but separated storage, dashboard provisioning and scoring into more services.
- The rules configuration constrained Cowrie rules to a custom set and included an unused Kafka block. Keep its rule thresholds and behaviour. The detection CLI resolved relative paths from its working directory.
- Serialized model bundles are executable pickle artifacts with library and module-path coupling. Rebuild them from documented training data. Preserve the old bundles and notebook in the private archive.

## Source inventory and disposition

| Original path | Purpose and disposition |
| --- | --- |
| `.gitattributes`, `.gitignore`, `requirements.txt` | Line-ending rules, basic ignores and all-in-one Python pins. Keep a minimal line-ending rule and split the runtime, dashboard and streaming dependencies. |
| `README.md`, `3_detection/README.md`, `4_ml_scoring/README.md` | Shared setup, detection reference and ML walkthrough. Replace with an independent operator guide. |
| `1_ingestion/filebeat.yml`, `1_ingestion/winlogbeat.yml` | Suricata and Windows Kafka shippers. Preserve accepted formats and provide loopback ingestion for operator-owned telemetry. |
| `1_ingestion/cowrie-shipper.sh`, `1_ingestion/honeypot.py` | Remote Cowrie log forwarding and a separate banner listener. Accept Cowrie JSONL exports with the same sensor role. |
| `2_processing/uces.py` | Spark source mapping, timestamp and IP normalization and stream deduplication. Keep mapping expressions and checkpointed Kafka input with portable settings. |
| `2_processing/features.py` | Spark network and endpoint window aggregation and parity checker. Keep Spark feature reports and retain Python equivalents for replay and model scoring. |
| `3_detection/detection/__init__.py`, `alerts.py`, `cli.py`, `correlate.py`, `ioc.py`, `normalize.py`, `pipeline.py`, `rules.py` in that package | Package marker, alert validation, JSONL interface, event correlation, IOC matching, defensive evidence mapping, orchestration and static/behavioural rules. Retain the detection engine and reuse its orchestration for model scoring. |
| `3_detection/config/detection.json`, `3_detection/.gitignore` | Cowrie rules and correlation settings, obsolete broker options and stage ignores. Keep rule settings in the detection package and consolidate ignores. |
| `3_detection/data/threat_intel/threatfox_normalized.csv`, `3_detection/threat_intel/iocs.json` | 2,625 ThreatFox indicator records across six types, plus a disconnected sample lookup file. Use the original dated CSV locally and preserve its abuse.ch provenance. |
| `3_detection/fetch_threatfox.py`, `3_detection/normalize_threatfox.py` | Optional authenticated refresh and JSON-to-CSV conversion. Consolidate as an explicit refresh command with an environment variable. |
| `3_detection/rules/rule_engine.py` | Legacy Cowrie-only wrapper that returned the first match or printed all matches. The pipeline provides the maintained interface. |
| `3_detection/tests/test_correlation.py`, `test_detection.py`, `test_false_positives.py`, `test_ioc_uces.py`, `test_pipeline_behaviour.py`, `test_rule_coverage.py`, `test_rules.py`, `test_windows_cmdline.py`, `fixtures/synthetic_events.jsonl` | Original detection, normalization and false-positive coverage and the Cowrie fixture. Retain. |
| `3_detection/scripts/benchmark_detection.py`, `benchmark_ioc.py`, `benchmark_ioc_diverse.py`, `benchmark_latency.py`, `benchmark_positive_detection.py` | Synthetic detection/IOC latency, throughput and allocation measurements. Retain reproducible local workloads with portable paths. |
| `3_detection/scripts/evaluate_behavioural_rules.py`, `evaluate_detection.py`, `evaluate_detection_quality.py`, `evaluate_ioc_quality.py` | Labelled evaluations for behavioural/static rules and IOC controls. Retain scripts and regenerate optional reports. |
| `3_detection/results/performance/{behavioural_quality_report.json,detection_quality_report.json,ioc_quality_report.json,latency_baseline_2026-10-31.csv,latency_report.md}` | Historical generated measurements, including one machine-specific latency baseline. Archive them as historical evidence. |
| `4_ml_scoring/uces_ml.py`, `score_stream.py`, `train_bundle.py` | Feature construction, Isolation Forest, range guard, fusion, window scoring and training. Preserve algorithms and make replay and persistent stream processing independent. |
| `4_ml_scoring/attack_sim.py`, `alerts_sample.jsonl` | Inert synthetic scenario generator and sample result documents. Keep the generator and regenerate current scores for the dashboard. |
| `4_ml_scoring/ml_pipeline.ipynb`, `outputs/models/ml_bundle.joblib`, `outputs/models/sample_bundle.joblib` in that stage | Historical notebook (14 code cells) and two fitted 5 MB binaries. Archive the notebook and models. Recreate models with the training command. |
| `5_dashboard/es_sink.py`, `5_dashboard/kibana_setup.py` | Elasticsearch indexing and seven Kibana panels. Replace with SQLite storage and a lightweight read-only API and dashboard. |
| `deploy/setup-vm.sh` | Installs packages and services on the shared Compute Engine deployment. Replace with optional local broker config and a Cloud Run container. |
| `tools/gen_uces_sample.py`, `latency_probe.py`, `watch-uces.ps1` | Deterministic three-source baseline, Elastic-specific latency checks and Windows Kafka monitoring. Keep the baseline generator and document independent observability. |
| `tools/test-endpoint.ps1`, `test-honeypot.ps1` | Live demo scripts tied to the previous sensor or network setup. Use inert scenario records, which require no activity against a host. |
| `docs/BDA-Project-Format.docx`, `BDA-Project-Report.docx`, `BDA-Project-Report-preview.pdf`, `BDA-Setup-Guide.docx`, `Network-Sensor-Setup-Guide.docx`, `Network-Sensor-Setup-Guide.pdf` | Coursework template, report and setup documentation, including personal and network details. Keep in the private backup. |
| `docs/Progress-Report-Detection.pdf`, `Synopsis-draft.docx`, `Synopsis-draft.pdf`, `Synopsis-final.pdf` | Previous coursework progress and proposals. Keep in the private backup. |
| `docs/screenshots/{attack-output.txt,attack-test-2026-12-01.png,fig5-dashboard-3day-replay.png,fig6a-attack-terminal.png,fig6b-attack-on-dashboard.png}` | Historical raw captures and dashboards. Keep in the private backup. |

## Cloud inventory and migration

The snapshot refers to a Compute Engine VM in `asia-south1-a` by instance name. The setup used Compute Engine CLI access, an overlay network and attached filesystem storage for broker logs, Spark checkpoints and Elasticsearch indices. Local shell and operating-system service permissions were used to bootstrap it. The snapshot contains no project ID, service account/IAM manifest, billing configuration, bucket, BigQuery dataset, Pub/Sub topic, Cloud Run service or API inventory. Project/account ownership, any firewall policy, enabled APIs, disk retention and billing require verification by an authorized owner. The repo contained machine addresses, personal setup notes and a test login literal. Their values are omitted here.

Existing infrastructure stays with its owner. Transfer only authorized, reviewed telemetry exports if needed. Retrain on a clean baseline from the new operator, initialize a fresh broker and checkpoints and verify parity before any cutover. The old owner can independently review active VM, disks/snapshots, firewall, IAM, billing, network membership and old sensor credentials. No cleanup requests were sent.

## Architecture and cost decision

Keep Kafka and Spark for live processing, plus dependency-light JSONL replay. Use Python and scikit-learn for the existing models, SQLite for durable results and stream state, and Flask with a responsive dashboard. Use one Spark application for streaming and optional Parquet feature reports. Manage a local broker with Docker Compose or the Apache Kafka distribution. Group source under `threat_stream/ingestion`, `processing`, `detection`, `scoring` and `web`, with independent `tests`, `tools`, `docs` and `deploy` directories.

| Dashboard option | Fit |
| --- | --- |
| Kibana | Preserves existing panels directly. Requires Elasticsearch and another service. |
| Grafana | Good time-series support. SQLite/backend integration and alert drill-down require extra configuration. |
| Superset or Metabase | Flexible BI exploration, with a separately maintained application covering a larger scope than the demo. |
| Streamlit | Quick notebook-style analytics and free demo hosting. A thin API and focused read-only dashboard fit the existing pipeline and cloud separation. |
| Flask and SQLite | Single application process with no separate data service. The dashboard can share the operator's local database or serve a synthetic snapshot. |

Recommend Cloud Run request-based billing for a public synthetic dashboard, with the operator-owned Kafka/Spark pipeline running locally. This separates the public demo from private security telemetry and avoids a continuously billed broker. A persistent private cloud pipeline would require a separate decision about managed streaming, persistent storage and cost. A service on Render or Railway, or Azure Container Apps, would also host the read-only dashboard. Cloud Run scales to zero and uses the same portable container without requiring a GitHub repo first.

Local execution adds **USD 0 in cloud charges**. Estimate **USD 0/month** for light Cloud Run demo traffic within the eligible monthly quotas shared by the billing account, with zero minimum instances. In Iowa, the request-based free tier is 180,000 vCPU-seconds, 360,000 GiB-seconds and 2 million requests. Registry storage, builds, logging and egress can add charges. Approve the billing project and public visibility before creating any resources. [Cloud Run pricing](https://cloud.google.com/run/pricing) · [Artifact Registry pricing](https://cloud.google.com/artifact-registry/pricing) · [Cloud Build pricing](https://cloud.google.com/build/pricing)

Proposed GitHub repository name **threat-stream**. Start with a new local history and add a personal destination only after approval. The original source snapshot and any original remote remain preserved.

## Verification after migration

- The 90-test suite covers the 86 existing detection regressions plus validation, score persistence and retry behavior, dashboard API responses, and the three-source Spark mapping and aggregation.
- A clean Python 3.13 install ran the demo and both Gunicorn launches. The demo produced 16,825 validated events, 11,454 scored windows and 400 Medium-or-higher windows. The browser displayed the score data and the Critical filter correctly on desktop. The layout fit a 390 px viewport.
- Apache Kafka 4.3.2 and Spark 4.1.1 processed all three raw input formats on a temporary loopback broker. The worker preserved the database while both Kafka and Spark restarted, and added scores from a new record after resuming the original checkpoint.
- The Spark Parquet report matched its Python feature equivalents across 3,553 network windows and 5,284 endpoint windows for the synthetic baseline. Static-rule, behavioural-rule and IOC evaluations also ran. The IOC self-consistency check matched all 2,625 inputs from the dated snapshot.
- The held-out synthetic ML evaluation measured recall of 94.4% for both anomaly and fused scoring. At the reported cutoffs, the false-positive rates were 0.87% and 2.95% respectively. Keep that trade-off visible when demonstrating the combined score.
- Docker and the Google Cloud CLI were unavailable on the verification machine. The local broker test used Apache's native distribution, and the production web check ran Gunicorn against the same read-only snapshot configuration. Google Cloud provisioning and GitHub publication require the operator's approval and account.
