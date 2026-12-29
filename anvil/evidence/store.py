"""Evidence store — content-addressed, append-only raw scanner output.

Each raw scanner run (its full JSON/text output) is written verbatim and keyed
by the SHA-256 of its content. A Finding references its evidence by that hash
(`evidence_ref`), so anyone reviewing finding #7 can pull the exact bytes the
scanner emitted and replay the derivation.
"""

from __future__ import annotations

import hashlib
import os
import threading
from pathlib import Path
from typing import Dict


class EvidenceStore:
    def __init__(self, root: Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        # In-memory index (full hash -> filename), loaded once; appends dedupe.
        self._index: Dict[str, str] = {}
        index_path = self.root / "index.tsv"
        if index_path.exists():
            for line in index_path.read_text(encoding="utf-8").splitlines():
                if "\t" in line:
                    digest, filename = line.split("\t", 1)
                    self._index[digest] = filename

    def put(self, content: str, label: str = "") -> str:
        """Store raw content; return its content hash (the evidence_ref).

        `label` is an optional human hint baked into the filename for browsing;
        it does not affect the hash, so identical output dedupes to one blob
        and one index line.
        """
        digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
        with self._lock:
            if digest in self._index:
                return digest
            safe_label = "".join(c if c.isalnum() or c in "-_." else "_" for c in label)
            name = f"{digest[:16]}_{safe_label}" if safe_label else digest[:16]
            path = self.root / f"{name}.raw"
            if not path.exists():
                # Atomic-ish write: temp file + rename, so a concurrent reader
                # never sees a half-written blob.
                tmp = self.root / f".{name}.tmp"
                tmp.write_text(content, encoding="utf-8")
                os.replace(tmp, path)
            self._index[digest] = path.name
            with (self.root / "index.tsv").open("a", encoding="utf-8") as fh:
                fh.write(f"{digest}\t{path.name}\n")
        return digest

    def get(self, evidence_ref: str) -> str:
        filename = self._index.get(evidence_ref)
        if filename is None:
            raise KeyError(f"No evidence stored for ref {evidence_ref}")
        return (self.root / filename).read_text(encoding="utf-8")
