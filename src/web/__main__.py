"""`python -m src.web` serves the web UI over plain HTTP on config.WEB_HOST. No login."""

import argparse

import uvicorn

import config
from src.web.server import create_app

if __name__ == "__main__":
	parser = argparse.ArgumentParser(description=__doc__)
	parser.add_argument("--port", type=int, default=8000)
	args = parser.parse_args()
	print(f"Web UI on http://{config.WEB_HOST}:{args.port} (no login, PoC, not for production)", flush=True)
	uvicorn.run(create_app(), host=config.WEB_HOST, port=args.port)
