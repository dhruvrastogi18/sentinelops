
import pytest

from monitoring.detection_password_spraying import (
    detect_password_spraying,
)


def create_event(username, source_ip, timestamp, event_type="LOGIN_FAILURE"):
    return {
        "event_id": f"event-{username}-{timestamp}",
        "timestamp": timestamp,
        "event_type": event_type,
        "username": username,
        "source_ip": source_ip,
        "status": "Failure",
    }


class TestPasswordSprayingDetection:

    def test_detects_multiple_accounts_from_same_ip(self):
        events = [
            create_event(
                username,
                "203.0.113.20",
                f"2026-12-21T14:4{index}:00+00:00",
            )
            for index, username in enumerate([
                "alex.morgan",
                "sarah.jones",
                "daniel.wilson",
                "admin.user",
                "service.account",
            ])
        ]

        detections = detect_password_spraying(events)

        assert len(detections) == 1
        assert detections[0]["targeted_accounts"] == 5
        assert detections[0]["source_ip"] == "203.0.113.20"

    def test_does_not_detect_fewer_than_five_accounts(self):
        events = [
            create_event(
                username,
                "203.0.113.20",
                f"2026-12-21T14:4{index}:00+00:00",
            )
            for index, username in enumerate([
                "alex.morgan",
                "sarah.jones",
                "daniel.wilson",
                "admin.user",
            ])
        ]

        assert detect_password_spraying(events) == []

    def test_does_not_combine_different_source_ips(self):
        events = [
            create_event(
                username,
                "203.0.113.20" if index < 3 else "198.51.100.40",
                f"2026-12-21T14:4{index}:00+00:00",
            )
            for index, username in enumerate([
                "alex.morgan",
                "sarah.jones",
                "daniel.wilson",
                "admin.user",
                "service.account",
            ])
        ]

        assert detect_password_spraying(events) == []

    def test_ignores_attempts_outside_time_window(self):
        events = [
            create_event(
                username,
                "203.0.113.20",
                f"2026-12-21T14:{minute:02d}:00+00:00",
            )
            for username, minute in [
                ("alex.morgan", 0),
                ("sarah.jones", 1),
                ("daniel.wilson", 2),
                ("admin.user", 3),
                ("service.account", 6),
            ]
        ]

        assert detect_password_spraying(events) == []

    def test_ignores_successful_logins(self):
        events = [
            create_event(
                username,
                "203.0.113.20",
                f"2026-12-21T14:4{index}:00+00:00",
                event_type="LOGIN_SUCCESS",
            )
            for index, username in enumerate([
                "alex.morgan",
                "sarah.jones",
                "daniel.wilson",
                "admin.user",
                "service.account",
            ])
        ]

        assert detect_password_spraying(events) == []

    def test_rejects_invalid_threshold(self):
        with pytest.raises(ValueError):
            detect_password_spraying([], threshold=1)

    def test_rejects_invalid_time_window(self):
        with pytest.raises(ValueError):
            detect_password_spraying([], window_minutes=0)
