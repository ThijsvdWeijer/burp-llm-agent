"""`python -m src.web` starts the local UI backend on 127.0.0.1 (the host is deliberately not configurable)."""

import argparse

import uvicorn

from src.web.server import create_app

HOST = "127.0.0.1"

if __name__ == "__main__":
	parser = argparse.ArgumentParser(description=__doc__)
	parser.add_argument("--port", type=int, default=8000)
	args = parser.parse_args()
	print(f"Local web UI backend on http://{HOST}:{args.port} (local only, PoC, not for production)")
	uvicorn.run(create_app(), host=HOST, port=args.port)
