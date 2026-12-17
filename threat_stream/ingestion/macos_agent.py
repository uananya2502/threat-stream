"""Entry point for the downloadable macOS sensor."""
import argparse

from .macos import collect
from .macos_network import collect_network


def add_transport_arguments(parser):
    parser.add_argument("--host", help="Unique device label (defaults to the Mac hostname)")
    parser.add_argument("--broker", default="localhost:9092")
    parser.add_argument("--tls-ca", help="CA certificate for an authorized remote Kafka listener")
    parser.add_argument("--tls-cert", help="Client certificate for an authorized remote Kafka listener")
    parser.add_argument("--tls-key", help="Client private key for an authorized remote Kafka listener")


def sample_interval(value):
    seconds = int(value)
    if seconds < 1:
        raise argparse.ArgumentTypeError("Expected a positive sample interval")
    return seconds


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    network = modes.add_parser("network", help="Report TCP and UDP connection metadata")
    network.add_argument("--sample-seconds", type=sample_interval, default=5)
    network.set_defaults(run=collect_network)
    security = modes.add_parser("security", help="Report selected Unified Log security verdicts")
    security.set_defaults(run=collect)
    for mode in (network, security):
        add_transport_arguments(mode)
    args = parser.parse_args()
    try:
        args.run(args)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Error: {error}\n")


if __name__ == "__main__":
    main()
