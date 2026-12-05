.PHONY: run test bench serve docker-build docker-run

run:
	uv run aegisvoice run-all

test:
	uv run pytest -v

bench:
	uv run aegisvoice bench

serve:
	uv run aegisvoice serve --host 0.0.0.0 --port 8000

docker-build:
	docker build -t aegisvoice:latest .

docker-run:
	docker run --rm aegisvoice:latest
