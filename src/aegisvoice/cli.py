"""AegisVoice CLI entrypoint (`run-all`, `bench`, `serve`)."""

from __future__ import annotations

import argparse
import asyncio
import subprocess
import sys

import uvicorn

from aegisvoice.benchmark import print_benchmark_report, run_benchmark


def _cmd_run_all(calls: int) -> int:
    print("[AegisVoice] Step 1/2: Running full pytest suite...")
    proc = subprocess.run([sys.executable, "-m", "pytest", "-v"], check=False)
    if proc.returncode != 0:
        print(f"[AegisVoice] ERROR: pytest exited with code {proc.returncode}")
        return proc.returncode

    print(f"[AegisVoice] Step 2/2: Running {calls:,}-call offline safety benchmark...")
    report = asyncio.run(run_benchmark(total_calls=calls))
    print_benchmark_report(report)

    if not report.chain_valid:
        print(f"[AegisVoice] ERROR: Hash-chain verification failed: {report.chain_message}")
        return 1

    print("[AegisVoice] ALL CHECKS & BENCHMARK PASSED.")
    return 0


def _cmd_bench(calls: int) -> int:
    report = asyncio.run(run_benchmark(total_calls=calls))
    print_benchmark_report(report)
    return 0 if report.chain_valid else 1


def _cmd_serve(host: str, port: int) -> int:
    uvicorn.run("aegisvoice.api:app", host=host, port=port, log_level="info")
    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI entry point bound to `aegisvoice` console script."""
    parser = argparse.ArgumentParser(
        prog="aegisvoice",
        description="AegisVoice: Enterprise AI Voice Agent Safety & Invariant Engine",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run_all_p = sub.add_parser("run-all", help="Run pytest suite and 100,000-call benchmark")
    run_all_p.add_argument("--calls", type=int, default=100_000, help="Number of benchmark calls")

    bench_p = sub.add_parser("bench", help="Run 100,000-call stress benchmark only")
    bench_p.add_argument("--calls", type=int, default=100_000, help="Number of benchmark calls")

    serve_p = sub.add_parser("serve", help="Start FastAPI service with Uvicorn")
    serve_p.add_argument("--host", default="0.0.0.0", help="Bind host")
    serve_p.add_argument("--port", type=int, default=8000, help="Bind port")

    args = parser.parse_args(argv)
    if args.command == "run-all":
        return _cmd_run_all(args.calls)
    if args.command == "bench":
        return _cmd_bench(args.calls)
    if args.command == "serve":
        return _cmd_serve(args.host, args.port)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
