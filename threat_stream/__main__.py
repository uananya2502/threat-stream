"""Command line for independent telemetry processing and demonstration."""
import argparse
import json
from pathlib import Path

from .ingestion.records import TOPICS, json_lines, validate_event

DEFAULT_CONFIG = Path(__file__).with_name("detection") / "config.json"
LOCAL = Path(".local")
DEFAULT_BROKER = "localhost:9092"


def validated(records):
    return list({event["event_id"]: event for event in map(validate_event, records)}.values())


def detector(path):
    from .detection.pipeline import DetectionPipeline
    return DetectionPipeline.from_config(path)


def demo(args):
    from .ingestion.baseline import generate
    from .scoring.model import save_bundle
    from .scoring.scenarios import build_scenarios
    from .scoring.train import train
    from .scoring.windows import write_jsonl
    from .storage import initialize

    args.database = args.output / "demo.sqlite"
    initialize(args.database, "demo")
    baseline = validated(generate())
    bundle = train(baseline, "2026-10-29", "2026-10-30")
    synthetic, _ = build_scenarios()
    if args.export:
        write_jsonl(args.output / "baseline.jsonl", baseline)
        write_jsonl(args.output / "demo-events.jsonl", sorted(baseline + synthetic, key=lambda e: e["event_time"]))
        for source in TOPICS:
            write_jsonl(args.output / f"{source}.jsonl",
                        (json.loads(row["raw"]) for row in baseline if row["source"] == source))
        save_bundle(args.output / "model.joblib", bundle["network"], bundle["endpoint"], bundle["common_ports"])
    publish(validated(baseline + synthetic), bundle, DEFAULT_CONFIG, args.database, "demo")


def publish(records, bundle, config, database, mode):
    from .scoring.windows import output_rows, score
    from .storage import replace_scores

    if not records:
        raise ValueError("Input must contain at least one event")
    frame = score(records, bundle, detector(config))
    replace_scores(database, output_rows(frame), mode)
    print(f"{len(records):,} events → {len(frame):,} scored windows → {database}")


def train_model(args):
    from .scoring.model import save_bundle
    from .scoring.train import train

    bundle = train(validated(json_lines(args.input)), args.calibration_start, args.calibration_end)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    save_bundle(args.output, bundle["network"], bundle["endpoint"], bundle["common_ports"])
    print(f"Saved model bundle to {args.output}")


def replay(args):
    from .scoring.model import load_bundle
    publish(validated(json_lines(args.input)), load_bundle(args.model), args.config, args.database, "replay")


def normalize(args):
    from pyspark.sql import functions as F

    from .processing.uces import as_json, normalise, session

    spark = session()
    try:
        incoming = spark.read.text(str(args.input)).select(
            "value", F.lit(TOPICS[args.source]).alias("topic"), F.current_timestamp().alias("timestamp")
        )
        events = as_json(normalise(incoming).dropDuplicates(["event_id"]))
        events.write.mode("errorifexists").text(str(args.output))
    finally:
        spark.stop()


def features(args):
    from .processing.features import endpoint_features, network_features, parse
    from .processing.uces import session
    from .scoring.model import load_bundle

    bundle = load_bundle(args.model)
    spark = session()
    try:
        events = parse(spark.read.text(str(args.input))).dropDuplicates(["event_id"])
        report = network_features(events, bundle["common_ports"]).unionByName(
            endpoint_features(events), allowMissingColumns=True
        )
        report.write.mode("errorifexists").partitionBy("entity_type").parquet(str(args.output))
    finally:
        spark.stop()


def serve(args):
    from .web.app import create_app
    create_app(args.database).run(host="127.0.0.1", port=args.port, debug=False)


def send_file(args):
    from kafka import KafkaProducer

    producer = KafkaProducer(bootstrap_servers=args.broker, acks="all")
    try:
        producer.partitions_for(TOPICS[args.source])
        pending = []
        count = 0
        for row in json_lines(args.input):
            payload = json.dumps(row, allow_nan=False).encode("utf-8")
            pending.append(producer.send(TOPICS[args.source], payload))
            count += 1
            if len(pending) == 500:
                for delivery in pending:
                    delivery.get(timeout=30)
                pending.clear()
        for delivery in pending:
            delivery.get(timeout=30)
        print(f"Published {count:,} events to {TOPICS[args.source]}")
    finally:
        producer.close(timeout=5)


def run_stream(args):
    from .processing.stream import StreamState, stream
    from .scoring.model import load_bundle

    state = StreamState(args.database, load_bundle(args.model), detector(args.config), args.lateness)
    stream(args.broker, args.checkpoint, state, once=args.once, idle_seconds=args.idle_seconds,
           max_offsets=args.max_offsets)


def positive_int(value):
    parsed = int(value)
    if parsed <= 0:
        raise argparse.ArgumentTypeError("Expected a positive integer")
    return parsed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("demo", help="Train on synthetic data and score the synthetic demo")
    command.add_argument("--output", type=Path, default=LOCAL / "demo")
    command.add_argument("--export", action="store_true", help="Also write JSONL samples and a model bundle")
    command.set_defaults(run=demo)

    command = commands.add_parser("train", help="Build a model from trusted baseline UCES JSONL")
    command.add_argument("input", type=Path)
    command.add_argument("--calibration-start", required=True)
    command.add_argument("--calibration-end", required=True)
    command.add_argument("--output", type=Path, default=LOCAL / "model.joblib")
    command.set_defaults(run=train_model)

    command = commands.add_parser("normalize", help="Convert one raw JSONL source to partitioned UCES JSONL using Spark")
    command.add_argument("source", choices=TOPICS)
    command.add_argument("input", type=Path)
    command.add_argument("output", type=Path)
    command.set_defaults(run=normalize)

    command = commands.add_parser("features", help="Write 60-second Spark feature windows as Parquet")
    command.add_argument("input", type=Path)
    command.add_argument("output", type=Path)
    command.add_argument("--model", type=Path, required=True)
    command.set_defaults(run=features)

    command = commands.add_parser("replay", help="Score a normalized JSONL file")
    command.add_argument("input", type=Path)
    command.add_argument("--model", type=Path, required=True)
    command.add_argument("--database", type=Path, default=LOCAL / "replay.sqlite")
    command.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    command.set_defaults(run=replay)

    command = commands.add_parser("send", help="Publish a sensor's JSONL export to Kafka")
    command.add_argument("source", choices=TOPICS)
    command.add_argument("input", type=Path)
    command.add_argument("--broker", default=DEFAULT_BROKER)
    command.set_defaults(run=send_file)

    from .ingestion.macos import collect
    from .ingestion.macos_agent import add_transport_arguments
    from .ingestion.macos_network import collect_network

    command = commands.add_parser("collect-macos", help="Send selected macOS Unified Log verdicts to Kafka")
    add_transport_arguments(command)
    command.set_defaults(run=collect)

    command = commands.add_parser("collect-network", aliases=["collect-macos-network"],
                                  help="Send Mac or Windows connection metadata to Kafka")
    add_transport_arguments(command)
    command.add_argument("--sample-seconds", type=positive_int, default=5)
    command.set_defaults(run=collect_network)

    command = commands.add_parser("stream", help="Stream raw Kafka topics through Spark and score UCES windows")
    command.add_argument("--model", type=Path, required=True)
    command.add_argument("--broker", default=DEFAULT_BROKER)
    command.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    command.add_argument("--database", type=Path, default=LOCAL / "stream.sqlite")
    command.add_argument("--checkpoint", type=Path, default=LOCAL / "checkpoint")
    command.add_argument("--max-offsets", type=positive_int, default=2000)
    command.add_argument("--lateness", type=positive_int, default=90)
    command.add_argument("--idle-seconds", type=positive_int, default=120)
    command.add_argument("--once", action="store_true", help="Process available data and close the final windows")
    command.set_defaults(run=run_stream)

    command = commands.add_parser("serve", help="Open the local read-only dashboard")
    command.add_argument("--database", type=Path, default=LOCAL / "demo" / "demo.sqlite")
    command.add_argument("--port", type=positive_int, default=8000)
    command.set_defaults(run=serve)

    args = parser.parse_args()
    try:
        args.run(args)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Error: {error}\n")


if __name__ == "__main__":
    main()
