"""Our own hard egress block (src/allowlist.py): independent of, and authoritative over, Burp's scope."""

from __future__ import annotations

import unittest
from unittest.mock import patch

import config
from src.allowlist import AllowlistError, assert_allowed


class AssertAllowedTests(unittest.TestCase):
	def test_host_on_the_list_with_no_port_restriction_is_allowed_on_any_port(self) -> None:
		with patch.object(config, "ALLOWED_HOSTS", ["192.168.178.65"]):
			assert_allowed("192.168.178.65", 4280)
			assert_allowed("192.168.178.65", 80)
			assert_allowed("192.168.178.65", 65535)

	def test_host_port_entry_allows_only_that_exact_port(self) -> None:
		with patch.object(config, "ALLOWED_HOSTS", ["192.168.178.65:4280"]):
			assert_allowed("192.168.178.65", 4280)
			with self.assertRaises(AllowlistError):
				assert_allowed("192.168.178.65", 4281)
			with self.assertRaises(AllowlistError):
				assert_allowed("192.168.178.65", 80)

	def test_host_matching_is_case_insensitive_but_otherwise_literal(self) -> None:
		with patch.object(config, "ALLOWED_HOSTS", ["Example.COM:443"]):
			assert_allowed("example.com", 443)
			assert_allowed("EXAMPLE.COM", 443)
			with self.assertRaises(AllowlistError):
				assert_allowed("example.com.evil.test", 443)
			with self.assertRaises(AllowlistError):
				assert_allowed("evil-example.com", 443)

	def test_host_not_on_the_list_is_refused_with_a_clear_message(self) -> None:
		with patch.object(config, "ALLOWED_HOSTS", ["192.168.178.65:4280"]):
			with self.assertRaisesRegex(AllowlistError, r"10\.0\.0\.1:80 is not on the allowed-hosts list \(192\.168\.178\.65:4280\)"):
				assert_allowed("10.0.0.1", 80)

	def test_empty_allowlist_refuses_everything(self) -> None:
		with patch.object(config, "ALLOWED_HOSTS", []):
			with self.assertRaises(AllowlistError):
				assert_allowed("192.168.178.65", 4280)

	def test_multiple_entries_are_each_tried(self) -> None:
		with patch.object(config, "ALLOWED_HOSTS", ["a.test:80", "b.test", "192.168.178.65:4280"]):
			assert_allowed("a.test", 80)
			assert_allowed("b.test", 12345)
			assert_allowed("192.168.178.65", 4280)
			with self.assertRaises(AllowlistError):
				assert_allowed("a.test", 81)

	def test_default_allowlist_is_derived_from_the_configured_target(self) -> None:
		"""config.py computes this default only if config_local.py did not set ALLOWED_HOSTS itself."""
		self.assertIn(f"{config.TARGET_HOST}:{config.TARGET_PORT}", config.ALLOWED_HOSTS)


if __name__ == "__main__":
	unittest.main()
