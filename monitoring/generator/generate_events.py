
import argparse
import json
import random
import uuid
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path


USERS = [
    "alex.morgan",
    "sarah.jones",
    "daniel.wilson",
    "admin.user",
    "service.account",
]

NORMAL_IPS = [
    "192.0.2.10",
    "192.0.2.25",
    "198.51.100.15",
]

SUSPICIOUS_IPS = [
    "198.51.100.40",
    "203.0.113.20",
]

NORMAL_LOCATIONS = [
    "Ireland",
    "United Kingdom",
]

UNUSUAL_LOCATIONS = [
    "Germany",
    "France",
    "Netherlands",
]

DEFAULT_START_TIME = "2026-01-01T00:00:00+00:00"


def create_id(rng):
    """Create a repeatable UUID using the seeded random generator."""
    return str(uuid.UUID(int=rng.getrandbits(128), version=4))


def create_event(
    rng,
    event_type,
    username,
    source_ip,
    location,
    timestamp,
    scenario_id,
    scenario_type,
    status,
    severity,
):
    """Create one synthetic security event."""

    return {
        "event_id": create_id(rng),
        "timestamp": timestamp.isoformat(),
        "event_type": event_type,
        "username": username,
        "source_ip": source_ip,
        "location": location,
        "status": status,
        "severity": severity,
        "scenario_id": scenario_id,
        "scenario_type": scenario_type,
    }


def generate_normal_activity(rng, count, start_time):
    """Generate independent normal login events."""

    events = []

    for _ in range(count):
        is_success = rng.random() < 0.95

        events.append(
            create_event(
                rng=rng,
                event_type=(
                    "LOGIN_SUCCESS" if is_success
                    else "LOGIN_FAILURE"
                ),
                username=rng.choice(USERS),
                source_ip=rng.choice(NORMAL_IPS),
                location=rng.choice(NORMAL_LOCATIONS),
                timestamp=start_time - timedelta(
                    days=rng.randint(1, 7),
                    seconds=rng.randint(0, 86400),
                ),
                scenario_id=create_id(rng),
                scenario_type="normal_activity",
                status="Success" if is_success else "Failure",
                severity="Low",
            )
        )

    return events


def generate_brute_force(rng, start_time):
    """Generate five consecutive failed login attempts."""

    events = []
    scenario_id = create_id(rng)
    username = rng.choice(USERS)
    source_ip = rng.choice(SUSPICIOUS_IPS)
    location = rng.choice(UNUSUAL_LOCATIONS)

    for attempt in range(5):
        events.append(
            create_event(
                rng=rng,
                event_type="LOGIN_FAILURE",
                username=username,
                source_ip=source_ip,
                location=location,
                timestamp=start_time + timedelta(
                    seconds=attempt * 30
                ),
                scenario_id=scenario_id,
                scenario_type="brute_force",
                status="Failure",
                severity="Medium",
            )
        )

    return events


def generate_password_spraying(rng, start_time):
    """Generate failed login attempts against multiple accounts."""

    events = []
    scenario_id = create_id(rng)
    source_ip = rng.choice(SUSPICIOUS_IPS)
    location = rng.choice(UNUSUAL_LOCATIONS)

    # Target every available user from the same source IP.
    targeted_users = rng.sample(USERS, k=len(USERS))

    for attempt, username in enumerate(targeted_users):
        events.append(
            create_event(
                rng=rng,
                event_type="LOGIN_FAILURE",
                username=username,
                source_ip=source_ip,
                location=location,
                timestamp=start_time + timedelta(
                    seconds=attempt * 30
                ),
                scenario_id=scenario_id,
                scenario_type="password_spraying",
                status="Failure",
                severity="Medium",
            )
        )

    return events


def generate_compromised_account(rng, start_time):
    """Generate four failures followed by a successful login."""

    events = []
    scenario_id = create_id(rng)
    username = rng.choice(USERS)
    source_ip = rng.choice(SUSPICIOUS_IPS)
    location = rng.choice(UNUSUAL_LOCATIONS)

    for attempt in range(4):
        events.append(
            create_event(
                rng=rng,
                event_type="LOGIN_FAILURE",
                username=username,
                source_ip=source_ip,
                location=location,
                timestamp=start_time + timedelta(
                    minutes=attempt
                ),
                scenario_id=scenario_id,
                scenario_type="compromised_account",
                status="Failure",
                severity="Medium",
            )
        )

    events.append(
        create_event(
            rng=rng,
            event_type="LOGIN_SUCCESS",
            username=username,
            source_ip=source_ip,
            location=location,
            timestamp=start_time + timedelta(minutes=5),
            scenario_id=scenario_id,
            scenario_type="compromised_account",
            status="Success",
            severity="High",
        )
    )

    return events


def generate_unusual_location(rng, start_time):
    """Generate a successful login from an unusual location."""

    scenario_id = create_id(rng)

    return [
        create_event(
            rng=rng,
            event_type="LOGIN_SUCCESS",
            username=rng.choice(USERS),
            source_ip=rng.choice(SUSPICIOUS_IPS),
            location=rng.choice(UNUSUAL_LOCATIONS),
            timestamp=start_time,
            scenario_id=scenario_id,
            scenario_type="unusual_location",
            status="Success",
            severity="Medium",
        )
    ]


def generate_privilege_escalation(rng, start_time):
    """Generate a privilege escalation event."""

    scenario_id = create_id(rng)

    return [
        create_event(
            rng=rng,
            event_type="PRIVILEGE_ESCALATION",
            username=rng.choice(
                ["alex.morgan", "sarah.jones", "daniel.wilson"]
            ),
            source_ip=rng.choice(NORMAL_IPS),
            location="Ireland",
            timestamp=start_time,
            scenario_id=scenario_id,
            scenario_type="privilege_escalation",
            status="Success",
            severity="High",
        )
    ]


def generate_events(number_of_events=100, seed=42, start_time=None):
    """Generate repeatable normal activity and complete security scenarios."""

    if number_of_events < 1:
        raise ValueError("number_of_events must be at least 1")

    rng = random.Random(seed)

    reference_time = datetime.fromisoformat(
        start_time or DEFAULT_START_TIME
    )

    if reference_time.tzinfo is None:
        raise ValueError("start_time must include a timezone.")

    events = []

    # Reserve half the dataset for normal baseline activity.
    baseline_count = number_of_events // 2

    events.extend(
        generate_normal_activity(
            rng,
            baseline_count,
            reference_time,
        )
    )

    remaining = number_of_events - len(events)

    scenario_generators = [
        generate_brute_force,
        generate_password_spraying,
        generate_compromised_account,
        generate_unusual_location,
        generate_privilege_escalation,
    ]

    # Add complete scenarios while at least five event slots remain.
    while remaining >= 5:
        generator = rng.choice(scenario_generators)

        scenario_start = reference_time + timedelta(
            seconds=rng.randint(0, 86400)
        )

        scenario_events = generator(rng, scenario_start)

        events.extend(scenario_events)
        remaining -= len(scenario_events)

    # Fill any remaining slots with normal activity.
    if remaining:
        events.extend(
            generate_normal_activity(
                rng,
                remaining,
                reference_time,
            )
        )

    events.sort(key=lambda event: event["timestamp"])

    return events


def save_events(events):
    """Save generated events as formatted JSON."""

    output_directory = (
        Path(__file__).resolve().parent.parent / "sample-data"
    )

    output_directory.mkdir(parents=True, exist_ok=True)

    output_file = output_directory / "security_events.json"

    with output_file.open("w", encoding="utf-8") as file:
        json.dump(events, file, indent=4)

    return output_file


def main():
    parser = argparse.ArgumentParser(
        description="Generate synthetic SentinelOps security events."
    )

    parser.add_argument(
        "--count",
        type=int,
        default=100,
        help="Number of events to generate.",
    )

    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Random seed for repeatable output.",
    )

    parser.add_argument(
        "--start-time",
        default=DEFAULT_START_TIME,
        help="Timezone-aware ISO timestamp for the dataset.",
    )

    args = parser.parse_args()

    if args.count < 1:
        parser.error("--count must be at least 1")

    try:
        events = generate_events(
            number_of_events=args.count,
            seed=args.seed,
            start_time=args.start_time,
        )
    except ValueError as error:
        parser.error(str(error))

    output_file = save_events(events)

    distribution = Counter(
        event["event_type"] for event in events
    )

    scenario_distribution = Counter(
        event["scenario_type"] for event in events
    )

    print(f"Generated {len(events)} synthetic security events.")
    print(f"Random seed: {args.seed}")
    print(f"Reference time: {args.start_time}")
    print(
        "Unique scenarios:",
        len({event["scenario_id"] for event in events}),
    )

    print("\nEvent distribution:")

    for event_type, count in sorted(distribution.items()):
        print(f"{event_type}: {count}")

    print("\nScenario distribution:")

    for scenario_type, count in sorted(
        scenario_distribution.items()
    ):
        print(f"{scenario_type}: {count}")

    print(f"\nOutput saved to: {output_file}")


if __name__ == "__main__":
    main()
