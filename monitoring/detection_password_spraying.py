
from collections import defaultdict
from datetime import datetime, timedelta


def detect_password_spraying(
    events,
    threshold=5,
    window_minutes=5,
):
    """
    Detect a single source IP attempting to access
    multiple distinct accounts within a short time window.
    """

    if threshold < 2 or window_minutes <= 0:
        raise ValueError("Invalid detection threshold or time window.")

    window = timedelta(minutes=window_minutes)

    failed_logins = defaultdict(list)

    for event in events:
        if event["event_type"] != "LOGIN_FAILURE":
            continue

        failed_logins[event["source_ip"]].append(event)

    detections = []

    for source_ip, attempts in failed_logins.items():
        attempts.sort(
            key=lambda event: datetime.fromisoformat(event["timestamp"])
        )

        for index, event in enumerate(attempts):
            start_time = datetime.fromisoformat(event["timestamp"])
            end_time = start_time + window

            matching_attempts = [
                attempt
                for attempt in attempts[index:]
                if start_time
                <= datetime.fromisoformat(attempt["timestamp"])
                <= end_time
            ]

            unique_users = {
                attempt["username"]
                for attempt in matching_attempts
            }

            if len(unique_users) >= threshold:
                detections.append({
                    "source_ip": source_ip,
                    "targeted_accounts": len(unique_users),
                    "usernames": sorted(unique_users),
                    "first_attempt": matching_attempts[0]["timestamp"],
                    "last_attempt": matching_attempts[-1]["timestamp"],
                    "event_ids": [
                        attempt["event_id"]
                        for attempt in matching_attempts
                    ],
                })

                break

    return detections
