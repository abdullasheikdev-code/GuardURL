"""GuardURL Stage 11 Competitive Benchmark Lab package."""

from __future__ import annotations

from typing import Any

__all__ = ["run_benchmark"]


def __getattr__(name: str) -> Any:
    if name == "run_benchmark":
        from ml.benchmark.benchmark_lab import run_benchmark

        return run_benchmark
    raise AttributeError(name)
