"""Copy to config_local.py (gitignored) and fill in. Values here replace the ones in config.py."""

TARGET_HOST = "127.0.0.1"
TARGET_PORT = 4280
TARGET_COOKIES = {
	# Every run logs in to DVWA fresh (src/dvwa_session.py), so PHPSESSID is never read from here -
	# this is only where the desired security level defaults from, when a task has no
	# setup.dvwa_security of its own (or in chat mode, with no task at all):
	# "security": "low",
}

# Uncomment and change only if your DVWA differs from the defaults in config.py:
# DVWA_LOGIN_PATH = "/login.php"
# DVWA_USERNAME = "admin"
# DVWA_PASSWORD = "password"

# Only needed if LLM_PROVIDER = "openai" (or --provider openai): an OpenAI-compatible
# /chat/completions endpoint, e.g. a locally hosted model. The real key is a secret, so it
# belongs here, never in config.py:
# LLM_PROVIDER = "openai"
# OPENAI_BASE_URL = "https://risotto5836.sab.re/v1"
# OPENAI_API_KEY = "..."
# MODEL = "glm-5.3-flash"

# Optional: by default ALLOWED_HOSTS is just TARGET_HOST:TARGET_PORT above (set automatically,
# after this file is loaded). Only set it explicitly if more than the one target must be
# reachable, e.g. a second host used by one task's setup:
# ALLOWED_HOSTS = ["127.0.0.1:4280", "127.0.0.1:4281", "internal-scanner.example"]
