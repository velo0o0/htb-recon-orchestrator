import unittest

from recon_orchestrator.scope import validate_target


class ValidateTargetTests(unittest.TestCase):
    def test_accepts_private_and_loopback_hosts(self):
        self.assertEqual(validate_target("10.10.10.5"), "10.10.10.5")
        self.assertEqual(validate_target("127.0.0.1"), "127.0.0.1")

    def test_rejects_public_addresses(self):
        with self.assertRaises(ValueError):
            validate_target("8.8.8.8")

    def test_rejects_hostnames_cidrs_and_ipv6(self):
        for value in ("example.com", "10.0.0.0/24", "2001:db8::1"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_target(value)


if __name__ == "__main__":
    unittest.main()
