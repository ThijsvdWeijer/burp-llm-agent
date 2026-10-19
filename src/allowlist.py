"""Our own hard egress block: independent of Burp's engagement scope, and authoritative over it.

Burp's scope (src/scope.py) can be edited live, in Burp, by the pentester; this cannot. It exists
so that once this agent is pointed at a real network over VPN, neither the model nor our own
setup code can reach anything but the hosts explicitly listed in config.ALLOWED_HOSTS, no matter
what Burp's scope says. assert_allowed() is called from both places a request can originate: the
agent loop (src/agent.py, for every model-requested call) and the DVWA login flow
(src/dvwa_session.py, for the setup requests it sends on its own).
"""

from __future__ import annotations

import config


class AllowlistError(ValueError):
	"""A target is not on config.ALLOWED_HOSTS; the request must not be sent."""


def assert_allowed(host: str, port: int) -> None:
	"""Raise AllowlistError unless (host, port) matches an entry in config.ALLOWED_HOSTS.

	Matching is literal and case-insensitive on the host string; there is no DNS resolution
	(resolving would itself be a bypass risk). An entry with no port ("host") matches any port
	on that host; an entry with a port ("host:port") matches only that port.
	"""
	host_key = str(host).lower()
	for entry in config.ALLOWED_HOSTS:
		entry_host, _, entry_port = entry.partition(":")
		if entry_host.lower() != host_key:
			continue
		if not entry_port or entry_port == str(port):
			return
	raise AllowlistError(
		f"{host}:{port} is not on the allowed-hosts list ({', '.join(config.ALLOWED_HOSTS)}); refusing to send"
	)
