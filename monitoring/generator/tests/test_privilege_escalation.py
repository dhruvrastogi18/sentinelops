
import unittest

from monitoring.detection_privilege_escalation import (
    detect_privilege_escalation,
)


class TestPrivilegeEscalationDetection(unittest.TestCase):

    def create_event(
        self,
        event_type="PRIVILEGE_ESCALATION",
        status="Success",
    ):
        return {
            "event_id": "test-event-001",
            "timestamp": "2026-12-21T10:00:00+00:00",
            "event_type": event_type,
            "username": "alex.morgan",
            "source_ip": "192.0.2.25",
            "location": "Ireland",
            "status": status,
            "severity": "High",
            "scenario_id": "test-scenario-001",
            "scenario_type": "privilege_escalation",
        }

    def test_detects_successful_privilege_escalation(self):
        events = [self.create_event()]

        detections = detect_privilege_escalation(events)

        self.assertEqual(len(detections), 1)
        self.assertEqual(
            detections[0]["username"],
            "alex.morgan",
        )

    def test_ignores_failed_privilege_escalation(self):
        events = [
            self.create_event(status="Failure")
        ]

        detections = detect_privilege_escalation(events)

        self.assertEqual(detections, [])

    def test_ignores_unrelated_events(self):
        events = [
            self.create_event(event_type="LOGIN_SUCCESS")
        ]

        detections = detect_privilege_escalation(events)

        self.assertEqual(detections, [])

    def test_preserves_investigation_details(self):
        events = [self.create_event()]

        detections = detect_privilege_escalation(events)

        detection = detections[0]

        self.assertEqual(detection["source_ip"], "192.0.2.25")
        self.assertEqual(detection["location"], "Ireland")
        self.assertEqual(detection["severity"], "High")
        self.assertEqual(detection["event_id"], "test-event-001")


if __name__ == "__main__":
    unittest.main()
