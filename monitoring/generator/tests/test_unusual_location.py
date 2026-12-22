
import unittest
from datetime import datetime, timedelta, timezone

from monitoring.detection_unusual_location import (
    detect_unusual_location,
)


class TestUnusualLocationDetection(unittest.TestCase):

    def setUp(self):
        self.reference_time = datetime(
            2026, 1, 1, 12, 0, tzinfo=timezone.utc
        )

        self.events = []

        # Historical baseline: Ireland and United Kingdom
        for i, location in enumerate(
            ["Ireland", "United Kingdom", "Ireland", "United Kingdom"]
        ):
            self.events.append({
                "event_id": f"baseline-{i}",
                "timestamp": (
                    self.reference_time - timedelta(days=2, hours=i)
                ).isoformat(),
                "event_type": "LOGIN_SUCCESS",
                "username": "alex.morgan",
                "source_ip": "192.0.2.10",
                "location": location,
                "status": "SUCCESS",
                "severity": "LOW",
                "scenario_id": f"baseline-{i}",
                "scenario_type": "normal_activity",
            })

    def add_login(self, location, username="alex.morgan",
                  hours_ago=1, event_id="test-login"):
        self.events.append({
            "event_id": event_id,
            "timestamp": (
                self.reference_time - timedelta(hours=hours_ago)
            ).isoformat(),
            "event_type": "LOGIN_SUCCESS",
            "username": username,
            "source_ip": "198.51.100.10",
            "location": location,
            "status": "SUCCESS",
            "severity": "LOW",
            "scenario_id": "test-scenario",
            "scenario_type": "normal_activity",
        })

    def test_detects_new_location(self):
        self.add_login("Germany")

        detections = detect_unusual_location(
    self.events,
    reference_time=self.reference_time,
)

        self.assertEqual(len(detections), 1)
        self.assertEqual(detections[0]["location"], "Germany")

    def test_does_not_detect_known_location(self):
        self.add_login("Ireland")

        detections = detect_unusual_location(
    self.events,
    reference_time=self.reference_time,
)

        self.assertEqual(detections, [])

    def test_does_not_detect_unknown_user_without_baseline(self):
        self.add_login("Germany", username="unknown.user")

        detections = detect_unusual_location(
    self.events,
    reference_time=self.reference_time,
)

        self.assertEqual(detections, [])

    def test_does_not_detect_failed_login(self):
        self.add_login("Germany")
        self.events[-1]["event_type"] = "LOGIN_FAILURE"

        detections = detect_unusual_location(
    self.events,
    reference_time=self.reference_time,
)

        self.assertEqual(detections, [])

    def test_ignores_baseline_outside_baseline_window(self):
        self.events = [
            event for event in self.events
            if event["event_id"] != "baseline-0"
        ]

        old_event = {
            "event_id": "old-baseline",
            "timestamp": (
                self.reference_time - timedelta(days=10)
            ).isoformat(),
            "event_type": "LOGIN_SUCCESS",
            "username": "alex.morgan",
            "source_ip": "192.0.2.10",
            "location": "Germany",
            "status": "SUCCESS",
            "severity": "LOW",
            "scenario_id": "old",
            "scenario_type": "normal_activity",
        }

        self.events.append(old_event)
        self.add_login("Germany")

        detections = detect_unusual_location(
    self.events,
    reference_time=self.reference_time,
)

        self.assertEqual(len(detections), 1)

    def test_ignores_login_outside_detection_window(self):
        self.add_login("Germany", hours_ago=30)

        detections = detect_unusual_location(
    self.events,
    reference_time=self.reference_time,
)

        self.assertEqual(detections, [])


if __name__ == "__main__":
    unittest.main()
