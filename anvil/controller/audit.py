"""Append-only, hash-chained, HMAC-signed audit log.

Every meaningful event (scan started, scanner invoked, scope violation, triage
decision, suppression change, report written) is appended as one JSON line.
Each entry carries the hash of the previous entry, so any deletion or edit of
history breaks the chain, and — when a signing key is configured — an HMAC over
the entry, so a wholesale rewrite of the file is detectable off-box too.
`verify_chain()` checks both. The last entry hash is cached in memory so
recording stays O(1) per event instead of rescanning the file.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

GENESIS = "0" * 64


class AuditLog:
    def __init__(self, path: Path, signing_key: Optional[str] = None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.touch(exist_ok=True)
        self.signing_key = signing_key if signing_key is not None else os.environ.get(
            "ANVIL_AUTH_SIGNING_KEY", ""
        )
        self._lock = threading.Lock()
        self._last_hash: Optional[str] = None  # lazy; loaded once from disk

    def _load_last_hash(self) -> str:
        if self._last_hash is None:
            last: str = GENESIS
            with self.path.open("r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if line:
                        last = json.loads(line)["entry_hash"]
            self._last_hash = last
        return self._last_hash

    @staticmethod
    def _hash_entry(entry: Dict[str, Any]) -> str:
        canonical = json.dumps(entry, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode()).hexdigest()

    def _sign(self, entry_hash: str) -> str:
        return hmac.new(
            self.signing_key.encode(), entry_hash.encode(), hashlib.sha256
        ).hexdigest()

    def record(self, event_type: str, data: Optional[Dict[str, Any]] = None) -> str:
        with self._lock:
            prev = self._load_last_hash()
            entry: Dict[str, Any] = {
                "ts": datetime.now(timezone.utc).isoformat(),
                "event_type": event_type,
                "data": data or {},
                "prev_hash": prev,
            }
            entry["entry_hash"] = self._hash_entry(entry)
            if self.signing_key:
                entry["sig"] = self._sign(entry["entry_hash"])
            line = json.dumps(entry, separators=(",", ":")) + "\n"
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line)  # single append; one write call under lock
            self._last_hash = entry["entry_hash"]
            return entry["entry_hash"]

    def verify_chain(self) -> bool:
        """Return True iff the hash chain (and any signatures) verify end-to-end."""
        prev = GENESIS
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                entry = json.loads(line)
                sig = entry.pop("sig", None)
                claimed = entry.pop("entry_hash")
                if entry["prev_hash"] != prev:
                    return False
                if self._hash_entry(entry) != claimed:
                    return False
                if sig is not None:
                    if not self.signing_key:
                        return False  # signed log, but no key to verify with
                    if not hmac.compare_digest(sig, self._sign(claimed)):
                        return False
                prev = claimed
        return True
