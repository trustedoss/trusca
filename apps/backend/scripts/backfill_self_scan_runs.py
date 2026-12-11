# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Record the latest succeeded scan of every project as a security check run.

``scripts/upgrade.sh`` runs this after the migrations. Safe to run again.

    docker-compose exec backend python -m scripts.backfill_self_scan_runs
"""

from __future__ import annotations

from core.db import sync_session_scope
from services.security_check_self_scan import backfill_self_scan_runs


def main() -> int:
    with sync_session_scope() as session:
        written = backfill_self_scan_runs(session)
    print(f"security check runs recorded for earlier scans: {written}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
