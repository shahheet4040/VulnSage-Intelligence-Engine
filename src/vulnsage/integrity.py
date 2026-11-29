import hashlib
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from .models import utc_now, Observation

logger = logging.getLogger("vulnsage.integrity")

GENESIS_HASH = "0" * 64

def compute_sha256(data: str | bytes) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()

class AuditLedger:
    """
    Append-only, cryptographic hash-chained audit ledger for evidence authenticity
    and tamper-evident chain of custody.
    """
    def __init__(self, ledger_file: Path | str = "reports/audit_ledger.jsonl"):
        self.ledger_file = Path(ledger_file)
        self.ledger_file.parent.mkdir(parents=True, exist_ok=True)
        if not self.ledger_file.exists() or self.ledger_file.stat().st_size == 0:
            self._init_genesis()

    def _init_genesis(self) -> None:
        """Create genesis block."""
        genesis_data = {"message": "VulnSage Tamper-Evident Evidence Ledger Initialized"}
        payload_digest = compute_sha256(json.dumps(genesis_data, sort_keys=True))
        ts = utc_now()
        block_content = f"0|{ts}|GENESIS|system|{payload_digest}|{GENESIS_HASH}"
        block_hash = compute_sha256(block_content)

        genesis_entry = {
            "index": 0,
            "timestamp_utc": ts,
            "event_type": "GENESIS",
            "actor": "system",
            "payload_digest": payload_digest,
            "previous_hash": GENESIS_HASH,
            "block_hash": block_hash,
            "data": genesis_data
        }
        with open(self.ledger_file, "w", encoding="utf-8") as f:
            f.write(json.dumps(genesis_entry, sort_keys=True) + "\n")

    def _get_last_block(self) -> dict[str, Any]:
        """Read the most recent block in the ledger."""
        last_line = ""
        if not self.ledger_file.exists():
            self._init_genesis()
        with open(self.ledger_file, "r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    last_line = line
        if not last_line:
            self._init_genesis()
            return self._get_last_block()
        return json.loads(last_line)

    def append_event(self, event_type: str, actor: str, data: dict[str, Any]) -> dict[str, Any]:
        """Append a new tamper-evident event to the ledger."""
        last_block = self._get_last_block()
        new_index = last_block["index"] + 1
        previous_hash = last_block["block_hash"]
        ts = utc_now()
        payload_digest = compute_sha256(json.dumps(data, sort_keys=True))

        block_content = f"{new_index}|{ts}|{event_type}|{actor}|{payload_digest}|{previous_hash}"
        block_hash = compute_sha256(block_content)

        entry = {
            "index": new_index,
            "timestamp_utc": ts,
            "event_type": event_type,
            "actor": actor,
            "payload_digest": payload_digest,
            "previous_hash": previous_hash,
            "block_hash": block_hash,
            "data": data
        }

        with open(self.ledger_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, sort_keys=True) + "\n")

        return entry

    def verify_chain(self) -> dict[str, Any]:
        """
        Verify the entire ledger from genesis to head.
        Detects any tampering, deletion, or modification of evidence records.
        """
        if not self.ledger_file.exists():
            return {"valid": False, "total_blocks": 0, "error": "Ledger file does not exist"}

        blocks = []
        with open(self.ledger_file, "r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    blocks.append(json.loads(line))

        if not blocks:
            return {"valid": False, "total_blocks": 0, "error": "Ledger is empty"}

        expected_prev = GENESIS_HASH
        for idx, block in enumerate(blocks):
            # Check block index continuity
            if block["index"] != idx:
                return {
                    "valid": False,
                    "tampered_index": idx,
                    "error": f"Block index discontinuity at block {idx} (found index {block['index']})"
                }

            # Check previous hash link
            if block["previous_hash"] != expected_prev:
                return {
                    "valid": False,
                    "tampered_index": idx,
                    "error": f"Hash chain broken at block {idx}: previous_hash mismatch"
                }

            # Verify block hash computation
            expected_payload_digest = compute_sha256(json.dumps(block["data"], sort_keys=True))
            if block["payload_digest"] != expected_payload_digest:
                return {
                    "valid": False,
                    "tampered_index": idx,
                    "error": f"Payload altered in block {idx}"
                }

            block_content = f"{block['index']}|{block['timestamp_utc']}|{block['event_type']}|{block['actor']}|{block['payload_digest']}|{block['previous_hash']}"
            computed_block_hash = compute_sha256(block_content)
            if block["block_hash"] != computed_block_hash:
                return {
                    "valid": False,
                    "tampered_index": idx,
                    "error": f"Block hash invalid for block {idx}"
                }

            expected_prev = block["block_hash"]

        return {
            "valid": True,
            "total_blocks": len(blocks),
            "latest_block_hash": blocks[-1]["block_hash"],
            "status": "Untampered chain of custody verified"
        }

def save_raw_evidence_file(
    content: str | bytes,
    source: str,
    target: str,
    evidence_dir: Path | str = "reports/raw_evidence"
) -> dict[str, Any]:
    """Preserves untouched scanner output in raw evidence vault with size and digest."""
    p_dir = Path(evidence_dir)
    p_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    safe_target = target.replace(":", "_").replace(".", "_")
    filename = f"{source}_{safe_target}_{ts}.raw"
    filepath = p_dir / filename

    if isinstance(content, str):
        raw_bytes = content.encode("utf-8")
    else:
        raw_bytes = content

    filepath.write_bytes(raw_bytes)
    digest = hashlib.sha256(raw_bytes).hexdigest()

    return {
        "file_path": str(filepath.resolve()),
        "file_name": filename,
        "size_bytes": len(raw_bytes),
        "sha256": digest,
        "acquired_at_utc": utc_now(),
        "source": source
    }

def verify_observations_integrity(observations: list[Observation]) -> dict[str, Any]:
    """Verify stored evidence text against original SHA-256 digests."""
    valid_count = 0
    tampered = []
    for obs in observations:
        if obs.verify_integrity():
            valid_count += 1
        else:
            tampered.append({
                "asset": obs.asset,
                "title": obs.title,
                "expected": obs.stored_digest,
                "computed": obs.evidence_sha256
            })
    return {
        "total": len(observations),
        "valid": valid_count,
        "tampered_count": len(tampered),
        "tampered_observations": tampered,
        "all_valid": len(tampered) == 0
    }
