"""Dynamic policy loader with Pydantic v2 validation and SHA-256 integrity hashing."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from pathlib import Path

import yaml
from pydantic import ValidationError

from aegisvoice.schemas import CompliancePolicy, LoadedPolicy


class PolicyLoadError(RuntimeError):
    """Raised when a compliance policy file is missing, malformed, or fails schema validation."""


def compute_bytes_sha256(raw_bytes: bytes) -> str:
    """Compute lowercase hexadecimal SHA-256 digest for raw bytes."""
    return hashlib.sha256(raw_bytes).hexdigest()


def load_policy(path: str | Path) -> LoadedPolicy:
    """Load, validate, and cryptographically hash a YAML compliance policy file.

    Args:
        path: Path to the YAML compliance policy file.

    Returns:
        LoadedPolicy containing the validated CompliancePolicy and its SHA-256 digest.

    Raises:
        PolicyLoadError: If the file cannot be read, parsed as YAML, or fails validation.
    """
    policy_path = Path(path)
    if not policy_path.is_file():
        raise PolicyLoadError(f"Policy file does not exist: {policy_path}")

    try:
        raw_bytes = policy_path.read_bytes()
    except OSError as exc:
        raise PolicyLoadError(f"Failed to read policy file '{policy_path}': {exc}") from exc

    digest = compute_bytes_sha256(raw_bytes)

    try:
        parsed = yaml.safe_load(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, yaml.YAMLError) as exc:
        raise PolicyLoadError(f"Invalid YAML in policy file '{policy_path}': {exc}") from exc

    if not isinstance(parsed, dict):
        raise PolicyLoadError(f"Policy file '{policy_path}' must define a top-level YAML mapping")

    try:
        policy = CompliancePolicy.model_validate(parsed)
    except ValidationError as exc:
        raise PolicyLoadError(f"Policy schema validation failed for '{policy_path}': {exc}") from exc

    return LoadedPolicy(
        policy=policy,
        sha256=digest,
        source_path=str(policy_path.resolve()),
        loaded_at_utc=datetime.now(timezone.utc),
    )
