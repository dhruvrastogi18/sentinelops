
from datetime import datetime, timedelta


def detect_brute_force_followed_by_success(
    events,
    threshold=4,
    window_minutes=15,
):
    """
    Detect successful logins preceded by repeated failures
    from the same username and source IP.
    """

    window = timedelta(minutes=window_minutes)

    failed_logins = [
        event for event in events
        if event["event_type"] == "LOGIN_FAILURE"
    ]

    successful_logins = [
        event for event in events
        if event["event_type"] == "LOGIN_SUCCESS"
    ]

    detections = []

    for success in successful_logins:
        success_time = datetime.fromisoformat(success["timestamp"])

        matching_failures = [
            event for event in failed_logins
            if event["username"] == success["username"]
            and event["source_ip"] == success["source_ip"]
            and success_time - window
            <= datetime.fromisoformat(event["timestamp"])
            <= success_time
        ]

        if len(matching_failures) >= threshold:
            detections.append({
                "username": success["username"],
                "source_ip": success["source_ip"],
                "failed_attempts": len(matching_failures),
                "success_time": success["timestamp"],
                "success_event_id": success["event_id"],
            })

    return detections
