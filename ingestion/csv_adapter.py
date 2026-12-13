# ingestion/csv_adapter.py
"""CSV/Parquet local source adapter (#3): reads a file into internal-schema events."""

from __future__ import annotations

from pathlib import Path

import pandas as pd

from ingestion.cloudwatch_connector import EventLimitExceeded


def _parse_bound(value, label: str):
    if value is None:
        return None
    ts = pd.to_datetime(value, utc=True, errors="coerce")
    if pd.isna(ts):
        raise ValueError(f"Invalid {label} {value!r}")
    return ts


class CSVAdapter:
    name = "csv"

    def __init__(self, path: str):
        self.path = path

    def fetch(
        self, start_time=None, end_time=None, max_events: int = 5000
    ) -> list[dict]:
        """Return all rows in the window.

        Raises FileNotFoundError for a missing file, ValueError for an invalid
        window, and EventLimitExceeded instead of returning a truncated batch.
        """
        p = Path(self.path)
        if not p.is_file():
            raise FileNotFoundError(f"Source file not found: {p}")
        start = _parse_bound(start_time, "start_time")
        end = _parse_bound(end_time, "end_time")
        if start is not None and end is not None and start > end:
            raise ValueError(f"Inverted time window: {start_time!r} > {end_time!r}")

        if p.suffix.lower() in (".parquet", ".pq"):
            df = pd.read_parquet(p)
        else:
            df = pd.read_csv(p)

        if (start is not None or end is not None) and "timestamp" in df.columns:
            ts = pd.to_datetime(df["timestamp"], utc=True, errors="coerce")
            keep = pd.Series(True, index=df.index)
            if start is not None:
                keep &= ts >= start
            if end is not None:
                keep &= ts <= end
            # Unparseable timestamps are kept so schema validation rejects and records them.
            df = df[keep | ts.isna()]

        if len(df) > max_events:
            raise EventLimitExceeded(
                f"{p.name} has {len(df)} events in window, above max_events={max_events}; "
                "no partial batch was returned."
            )
        return df.to_dict(orient="records")
