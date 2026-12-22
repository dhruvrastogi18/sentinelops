
import unittest
from monitoring.detection import (
    detect_brute_force_followed_by_success,
)


class TestBruteForceDetection(unittest.TestCase):

    def create_event(
        self, event_type, timestamp, username="test.user",
        source_ip="192.0.2.10"
    ):
        return {
            "event_id": f"id-{timestamp}-{event_type}",
            "event_type": event_type,
            "timestamp": timestamp,
            "username": username,
            "source_ip": source_ip,
        }

    def test_detects_four_failures_followed_by_success(self):
        events = [
            self.create_event("LOGIN_FAILURE", f"2026-01-01T10:0{i}:00+00:00")
            for i in range(1, 5)
        ]
        events.append(
            self.create_event("LOGIN_SUCCESS", "2026-01-01T10:05:00+00:00")
        )

        detections = detect_brute_force_followed_by_success(events)

        self.assertEqual(len(detections), 1)
        self.assertEqual(detections[0]["failed_attempts"], 4)

    def test_does_not_detect_three_failures(self):
        events = [
            self.create_event("LOGIN_FAILURE", f"2026-01-01T10:0{i}:00+00:00")
            for i in range(1, 4)
        ]
        events.append(
            self.create_event("LOGIN_SUCCESS", "2026-01-01T10:05:00+00:00")
        )

        detections = detect_brute_force_followed_by_success(events)

        self.assertEqual(len(detections), 0)

    def test_does_not_match_different_source_ip(self):
        events = [
            self.create_event("LOGIN_FAILURE", f"2026-01-01T10:0{i}:00+00:00")
            for i in range(1, 5)
        ]
        events.append(
            self.create_event(
                "LOGIN_SUCCESS",
                "2026-01-01T10:05:00+00:00",
                source_ip="198.51.100.20",
            )
        )

        detections = detect_brute_force_followed_by_success(events)

        self.assertEqual(len(detections), 0)

    def test_does_not_match_failures_outside_window(self):
        events = [
            self.create_event("LOGIN_FAILURE", f"2026-01-01T09:{i:02d}:00+00:00")
            for i in range(40, 44)
        ]
        events.append(
            self.create_event("LOGIN_SUCCESS", "2026-01-01T10:00:00+00:00")
        )

        detections = detect_brute_force_followed_by_success(events)

        self.assertEqual(len(detections), 0)


if __name__ == "__main__":
    unittest.main()
