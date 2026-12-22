
import argparse
import json
import os
import sys
from pathlib import Path

from azure.identity import AzureCliCredential
from azure.monitor.ingestion import LogsIngestionClient
from azure.core.exceptions import AzureError


PROJECT_ROOT = Path(__file__).resolve().parents[1]
EVENTS_FILE = PROJECT_ROOT / "monitoring" / "sample-data" / "security_events.json"

STREAM_NAME = "Custom-SentinelOps"


def load_events(limit=None, offset=0):
    """Load synthetic security events from the generated JSON file."""

    with EVENTS_FILE.open("r", encoding="utf-8") as file:
        events = json.load(file)

    if not isinstance(events, list):
        raise ValueError("Expected the JSON file to contain a list of events.")

    if offset < 0:
        raise ValueError("Offset cannot be negative.")

    if limit is not None:
        events = events[offset:offset + limit]
    else:
        events = events[offset:]

    return events


def main():
    parser = argparse.ArgumentParser(
        description="Send SentinelOps synthetic events to Azure Log Analytics."
    )

    parser.add_argument(
        "--limit",
        type=int,
        default=10,
        help="Maximum number of events to upload (default: 10).",
    )

    parser.add_argument(
        "--offset",
        type=int,
        default=0,
        help="Number of events to skip before uploading (default: 0).",
    )

    args = parser.parse_args()

    if args.limit <= 0:
        parser.error("--limit must be greater than zero.")

    if args.offset < 0:
        parser.error("--offset cannot be negative.")

    endpoint = os.getenv("SENTINELOPS_DCR_ENDPOINT")
    dcr_immutable_id = os.getenv("SENTINELOPS_DCR_IMMUTABLE_ID")

    if not endpoint or not dcr_immutable_id:
        print("Error: DCR environment variables are missing.")
        sys.exit(1)

    credential = None
    client = None

    try:
        events = load_events(
            limit=args.limit,
            offset=args.offset,
        )

        if not events:
            print("No events found to upload.")
            return

        print(f"Preparing to upload {len(events)} events...")
        print(f"Starting from event number {args.offset + 1}.")

        credential = AzureCliCredential()

        client = LogsIngestionClient(
            endpoint=endpoint,
            credential=credential,
        )

        client.upload(
            rule_id=dcr_immutable_id,
            stream_name=STREAM_NAME,
            logs=events,
        )

        print(
            f"Successfully submitted {len(events)} events to Azure."
        )

    except (AzureError, OSError, ValueError, json.JSONDecodeError) as error:
        print(f"Ingestion failed: {error}")
        sys.exit(1)

    finally:
        if client is not None:
            client.close()

        if credential is not None:
            credential.close()


if __name__ == "__main__":
    main()
