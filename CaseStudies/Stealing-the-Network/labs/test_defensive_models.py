"""Offline defensive controls lab: synthetic records only, no network or files."""
import hashlib
import unittest

# A model of intended policy, not a production firewall.
ALLOWED = frozenset({
    ("staff", "app", "https"),
    ("app", "data", "db"),
    ("guest", "internet", "https"),
    ("admin", "management", "ssh"),
})
EXPECTED = frozenset({("gateway", "https"), ("app", "https")})
BASELINE = b"approved configuration version 1\n"
EVENTS = (
    ("2026-01-01T12:00:00Z", "gateway", "deny"),
    ("2026-01-01T12:00:03Z", "identity", "reject"),
    ("2026-01-01T12:03:00Z", "collector", "heartbeat_missing"),
    ("2026-01-01T12:04:00Z", "gateway", "allow"),
)

def permitted(source, destination, service):
    return (source, destination, service) in ALLOWED

def inventory_diff(observed):
    observed = frozenset(observed)
    return sorted(observed - EXPECTED), sorted(EXPECTED - observed)

def approved_request(verified, approved, expired):
    return verified and approved and not expired

def digest(data):
    return hashlib.sha256(data).hexdigest()

def timeline(events):
    return sorted(events, key=lambda event: event[0])

def telemetry_gaps(events):
    return sorted({source for _, source, kind in events
                   if kind == "heartbeat_missing"})

def recover(candidate, known_good):
    return candidate if digest(candidate) == digest(known_good) else known_good

class DefensiveLabs(unittest.TestCase):
    def test_allowed_application(self):
        self.assertTrue(permitted("staff", "app", "https"))

    def test_guest_internal_denied(self):
        self.assertFalse(permitted("guest", "app", "https"))
        self.assertFalse(permitted("guest", "data", "db"))

    def test_direct_staff_database_denied(self):
        self.assertFalse(permitted("staff", "data", "db"))

    def test_management_boundary(self):
        self.assertTrue(permitted("admin", "management", "ssh"))
        self.assertFalse(permitted("staff", "management", "ssh"))

    def test_unknown_service_default_deny(self):
        self.assertFalse(permitted("staff", "app", "unknown"))

    def test_inventory_drift(self):
        extra, missing = inventory_diff([("gateway", "https"),
                                         ("app", "unexpected")])
        self.assertEqual(extra, [("app", "unexpected")])
        self.assertEqual(missing, [("app", "https")])

    def test_clean_inventory(self):
        self.assertEqual(inventory_diff(EXPECTED), ([], []))

    def test_identity_policy(self):
        self.assertTrue(approved_request(True, True, False))
        self.assertFalse(approved_request(False, True, False))
        self.assertFalse(approved_request(True, False, False))
        self.assertFalse(approved_request(True, True, True))

    def test_integrity(self):
        self.assertEqual(digest(BASELINE), digest(BASELINE))
        self.assertNotEqual(digest(BASELINE), digest(BASELINE + b"change"))

    def test_timeline(self):
        self.assertEqual(timeline(reversed(EVENTS)), list(EVENTS))

    def test_missing_telemetry(self):
        self.assertEqual(telemetry_gaps(EVENTS), ["collector"])
        self.assertEqual(telemetry_gaps(EVENTS[:2]), [])

    def test_recovery(self):
        self.assertEqual(recover(b"unexpected", BASELINE), BASELINE)
        self.assertEqual(recover(BASELINE, BASELINE), BASELINE)

if __name__ == "__main__":
    unittest.main(verbosity=2)
