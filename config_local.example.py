"""Copy to config_local.py (gitignored) and fill in. Values here replace the ones in config.py."""

TARGET_HOST = "127.0.0.1"
TARGET_PORT = 4280
TARGET_COOKIES = {
	# Optional fallback session, used only when a task has no setup.needs_login (or in chat mode
	# with no task). Tasks with setup.needs_login log in automatically instead (src/dvwa_session.py).
	# "PHPSESSID": "...",
	# "security": "low",
}

# Uncomment and change only if your DVWA differs from the defaults in config.py:
# DVWA_LOGIN_PATH = "/login.php"
# DVWA_USERNAME = "admin"
# DVWA_PASSWORD = "password"
