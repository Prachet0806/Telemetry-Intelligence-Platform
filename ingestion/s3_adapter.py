# ingestion/s3_adapter.py
"""S3 source adapter (#3): downloads a key then delegates to CSVAdapter."""

from __future__ import annotations

import tempfile
from pathlib import Path


class S3Adapter:
    name = "s3"

    def __init__(self, bucket: str, key: str, region: str = "us-east-1"):
        self.bucket = bucket
        self.key = key
        self.region = region

    def fetch(
        self, start_time=None, end_time=None, max_events: int = 5000
    ) -> list[dict]:
        """Download the object and parse it. AWS and parsing errors propagate."""
        import boto3  # type: ignore

        from ingestion.csv_adapter import CSVAdapter

        s3 = boto3.client("s3", region_name=self.region)
        suffix = Path(self.key).suffix or ".csv"
        # Directory (not an open NamedTemporaryFile) so Windows can write to it,
        # and the download is removed on exit whatever happens.
        with tempfile.TemporaryDirectory() as tmp_dir:
            local = str(Path(tmp_dir) / f"object{suffix}")
            s3.download_file(self.bucket, self.key, local)
            return CSVAdapter(local).fetch(start_time, end_time, max_events)
