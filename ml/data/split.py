"""Leakage-free registered-domain + temporal dataset splitting."""

from __future__ import annotations

import argparse
from pathlib import Path

import numpy as np
import pandas as pd

PROCESSED_DIR = Path(__file__).resolve().parent / "processed"


def split_dataset(
    df: pd.DataFrame,
    *,
    seed: int = 42,
    val_frac: float = 0.15,
    test_frac: float = 0.15,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Split URLs by registered_domain with recent first_seen records held out in test."""
    if df.empty:
        raise ValueError("Cannot split an empty dataset")

    work = df.copy()
    work["first_seen"] = pd.to_datetime(work["first_seen"], utc=True, errors="coerce", format="ISO8601")

    # 1. Select the most recent test_frac of domains per timestamped source so one feed's
    #    collection window does not push 80%+ of its rows into test, while preserving global
    #    most-recent period holdout and strict domain-group isolation.
    timed = work.dropna(subset=["first_seen"])
    recent_test_domains: set[str] = set()
    if not timed.empty:
        max_global_ts = timed["first_seen"].max()
        recent_test_domains.update(
            timed.loc[timed["first_seen"] == max_global_ts, "registered_domain"].unique()
        )
        for _src, grp in timed.groupby("source", sort=True):
            dom_max = grp.groupby("registered_domain")["first_seen"].max()
            if len(dom_max) < 3:
                continue
            cutoff = dom_max.quantile(1.0 - test_frac)
            selected = dom_max[dom_max >= cutoff].index.tolist()
            # Guard against flat tied timestamps grabbing > 2*test_frac of domains in a source
            max_allowed = max(1, int(round(len(dom_max) * min(0.35, test_frac * 1.5))))
            if len(selected) > max_allowed:
                selected = dom_max.sort_values(ascending=False).head(max_allowed).index.tolist()
            recent_test_domains.update(selected)

    # Cap temporal test domain share if one giant platform pushed test too large; assign remaining
    # domains deterministically to reach target train/val/test ratios with zero domain overlap.
    all_domains = work["registered_domain"].unique().tolist()
    rng = np.random.default_rng(seed)

    domain_labels = (
        work.groupby("registered_domain")["label"].max().reindex(all_domains).to_numpy()
    )
    domain_is_recent = np.array([d in recent_test_domains for d in all_domains], dtype=bool)

    train_domains: set[str] = set()
    val_domains: set[str] = set()
    test_domains: set[str] = set(recent_test_domains)

    remaining_indices = np.where(~domain_is_recent)[0]
    rng.shuffle(remaining_indices)

    # Stratify remaining domains by domain-level max label (0 vs 1)
    for lbl in (1, 0):
        lbl_idx = [i for i in remaining_indices if domain_labels[i] == lbl]
        if not lbl_idx:
            continue
        n_total_lbl = sum(1 for i, _d in enumerate(all_domains) if domain_labels[i] == lbl)
        n_recent_lbl = sum(
            1 for i, _d in enumerate(all_domains) if domain_labels[i] == lbl and _d in test_domains
        )
        n_test_needed = max(0, int(round(n_total_lbl * test_frac)) - n_recent_lbl)
        n_val_needed = max(1, int(round(n_total_lbl * val_frac))) if len(lbl_idx) >= 3 else 0
        if n_test_needed + n_val_needed >= len(lbl_idx):
            n_test_needed = min(n_test_needed, max(0, len(lbl_idx) - 2))
            n_val_needed = min(n_val_needed, max(0, len(lbl_idx) - n_test_needed - 1))

        test_slice = lbl_idx[:n_test_needed]
        val_slice = lbl_idx[n_test_needed : n_test_needed + n_val_needed]
        train_slice = lbl_idx[n_test_needed + n_val_needed :]

        for i in test_slice:
            test_domains.add(all_domains[i])
        for i in val_slice:
            val_domains.add(all_domains[i])
        for i in train_slice:
            train_domains.add(all_domains[i])

    # Hard guarantee: zero registered_domain intersection across splits
    if train_domains & val_domains:
        raise RuntimeError("Domain overlap between train and val")
    if train_domains & test_domains:
        raise RuntimeError("Domain overlap between train and test")
    if val_domains & test_domains:
        raise RuntimeError("Domain overlap between val and test")

    train_df = work[work["registered_domain"].isin(train_domains)].reset_index(drop=True)
    val_df = work[work["registered_domain"].isin(val_domains)].reset_index(drop=True)
    test_df = work[work["registered_domain"].isin(test_domains)].reset_index(drop=True)
    return train_df, val_df, test_df


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Create domain-grouped & temporal splits.")
    parser.add_argument("--input", type=Path, default=PROCESSED_DIR / "urls.parquet")
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args(argv)

    df = pd.read_parquet(args.input)
    train_df, val_df, test_df = split_dataset(df, seed=args.seed)

    train_df.to_parquet(PROCESSED_DIR / "train.parquet", index=False)
    val_df.to_parquet(PROCESSED_DIR / "val.parquet", index=False)
    test_df.to_parquet(PROCESSED_DIR / "test.parquet", index=False)

    for name, part in (("train", train_df), ("val", val_df), ("test", test_df)):
        pos = int((part["label"] == 1).sum())
        neg = int((part["label"] == 0).sum())
        doms = int(part["registered_domain"].nunique())
        print(f"[split] {name}: rows={len(part)} (mal={pos}, ben={neg}) domains={doms}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
