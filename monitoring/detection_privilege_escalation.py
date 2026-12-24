
def detect_privilege_escalation(events):
    """
    Detect successful privilege escalation events.

    Each successful event generates an alert for investigation.
    This version does not determine whether the escalation
    was authorised.
    """

    detections = []

    for event in events:
        if (
            event["event_type"] == "PRIVILEGE_ESCALATION"
            and event["status"].lower() == "success"
        ):
            detections.append({
                "username": event["username"],
                "source_ip": event["source_ip"],
                "location": event["location"],
                "timestamp": event["timestamp"],
                "severity": event["severity"],
                "event_id": event["event_id"],
                "scenario_id": event["scenario_id"],
            })

    return detections
