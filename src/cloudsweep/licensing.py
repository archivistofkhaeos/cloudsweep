from datetime import datetime, timedelta, timezone
from enum import Enum
import hashlib
from pathlib import Path
import platform
import uuid

import httpx
from pydantic import BaseModel

POLAR_API_BASE = "https://api.polar.sh/v1/customer-portal/license-keys"
POLAR_ORG_ID = "e37309d5-c1d7-46cc-b64e-116ae8a182b0"
PRO_BENEFIT_ID = "7e83babb-8653-4ddb-b78c-157cd668de33"
GUARD_BENEFIT_ID = "YOUR_GUARD_BENEFIT_UUID"

CACHE_PATH = Path.home() / ".config" / "cloudsweep" / "license.json"
GRACE_DAYS = 7


class LicenseTier(str, Enum):
    FREE = "free"
    PRO = "pro"
    GUARD = "guard"


class LicenseState(BaseModel):
    tier: LicenseTier = LicenseTier.FREE
    key: str | None = None
    activation_id: str | None = None
    last_verified_at: datetime | None = None
    expires_at: datetime | None = None

    @property
    def is_paid(self) -> bool:
        return self.tier in (LicenseTier.PRO, LicenseTier.GUARD)


def _machine_fingerprint() -> str:
    raw = f"{platform.node()}-{uuid.getnode()}-{platform.system()}"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def _save_cache(state: LicenseState) -> None:
    CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
    CACHE_PATH.write_text(state.model_dump_json(indent=2), encoding="utf-8")


def _load_cache() -> LicenseState | None:
    if not CACHE_PATH.exists():
        return None
    try:
        return LicenseState.model_validate_json(CACHE_PATH.read_text(encoding="utf-8"))
    except Exception:
        return None


def _tier_from_benefit(benefit_id: str | None) -> LicenseTier:
    if benefit_id == GUARD_BENEFIT_ID:
        return LicenseTier.GUARD
    if benefit_id == PRO_BENEFIT_ID:
        return LicenseTier.PRO
    return LicenseTier.PRO


def activate_license(key: str) -> LicenseState:
    """Activates a Polar license key on this machine and writes the local cache."""
    payload = {
        "key": key.strip(),
        "organization_id": POLAR_ORG_ID,
        "label": f"{platform.node()} ({_machine_fingerprint()})",
    }
    response = httpx.post(f"{POLAR_API_BASE}/activate", json=payload, timeout=10.0)
    response.raise_for_status()
    data = response.json()

    license_obj = data.get("license_key", {})
    if license_obj.get("status") != "granted":
        raise ValueError(f"License key is not active (status={license_obj.get('status')}).")

    state = LicenseState(
        tier=_tier_from_benefit(license_obj.get("benefit_id")),
        key=key.strip(),
        activation_id=data.get("id"),
        last_verified_at=datetime.now(timezone.utc),
        expires_at=license_obj.get("expires_at"),
    )
    _save_cache(state)
    return state


def get_license_state(force_refresh: bool = False) -> LicenseState:
    """Returns current tier, revalidating with Polar only after the 7-day cache window."""
    cached = _load_cache()
    if not cached or not cached.key:
        return LicenseState(tier=LicenseTier.FREE)

    now = datetime.now(timezone.utc)
    if cached.expires_at and cached.expires_at < now:
        return LicenseState(tier=LicenseTier.FREE)

    cache_fresh = (
        cached.last_verified_at is not None
        and (now - cached.last_verified_at) < timedelta(days=GRACE_DAYS)
    )
    if cache_fresh and not force_refresh:
        return cached

    payload: dict[str, str] = {
        "key": cached.key,
        "organization_id": POLAR_ORG_ID,
    }
    if cached.activation_id:
        payload["activation_id"] = cached.activation_id

    try:
        response = httpx.post(f"{POLAR_API_BASE}/validate", json=payload, timeout=8.0)
        if response.status_code != 200:
            return LicenseState(tier=LicenseTier.FREE)

        data = response.json()
        if data.get("status") != "granted":
            return LicenseState(tier=LicenseTier.FREE)

        refreshed = cached.model_copy(
            update={
                "tier": _tier_from_benefit(data.get("benefit_id")),
                "last_verified_at": now,
                "expires_at": data.get("expires_at"),
            }
        )
        _save_cache(refreshed)
        return refreshed
    except httpx.HTTPError:
        if cached.last_verified_at and (now - cached.last_verified_at) < timedelta(days=14):
            return cached
        return LicenseState(tier=LicenseTier.FREE)
