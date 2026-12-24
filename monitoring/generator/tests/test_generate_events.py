
import sys
import unittest
from collections import defaultdict
from pathlib import Path

# Make the generator module available to the tests.
sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1]),
)

from generate_events import generate_events


class TestSecurityEventGenerator(unittest.TestCase):

    def setUp(self):
        self.events = generate_events(
            number_of_events=100,
            seed=42,
        )

    def test_exact_event_count(self):
        self.assertEqual(len(self.events), 100)

    def test_event_ids_are_unique(self):
        event_ids = [event["event_id"] for event in self.events]
        self.assertEqual(len(event_ids), len(set(event_ids)))

    def test_scenario_ids_are_present(self):
        for event in self.events:
            self.assertTrue(event["scenario_id"])

    def test_generation_is_repeatable(self):
        second_run = generate_events(
            number_of_events=100,
            seed=42,
        )
        self.assertEqual(self.events, second_run)

    def test_events_are_chronologically_sorted(self):
        timestamps = [
            event["timestamp"] for event in self.events
        ]
        self.assertEqual(timestamps, sorted(timestamps))

    def test_attack_scenarios_are_complete(self):
        scenarios = defaultdict(list)

        for event in self.events:
            scenarios[event["scenario_id"]].append(event)

        for scenario_events in scenarios.values():
            event_types = [
                event["event_type"] for event in scenario_events
            ]

            if len(scenario_events) == 1:
                continue

            self.assertIn(
                event_types,
                [
                    ["LOGIN_FAILURE"] * 5,
                    ["LOGIN_FAILURE"] * 4 + ["LOGIN_SUCCESS"],
                ],
                msg=f"Incomplete or unexpected scenario: {event_types}",
            )

    
    def test_attack_events_share_user_and_ip(self):
        scenarios = defaultdict(list)

        for event in self.events:
            scenarios[event["scenario_id"]].append(event)

        for scenario_events in scenarios.values():
            if len(scenario_events) <= 1:
                continue

            usernames = {
                event["username"] for event in scenario_events
            }
            source_ips = {
                event["source_ip"] for event in scenario_events
            }

            scenario_type = scenario_events[0]["scenario_type"]

            self.assertEqual(
                len(source_ips),
                1,
                msg=f"{scenario_type} should use one source IP",
            )

            if scenario_type == "password_spraying":
                self.assertEqual(
                    len(usernames),
                    5,
                    msg="Password spraying should target five accounts",
                )
            else:
                self.assertEqual(
                    len(usernames),
                    1,
                    msg=f"{scenario_type} should target one account",
                )



if __name__ == "__main__":
    unittest.main()
