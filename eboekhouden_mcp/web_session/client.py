"""Modular web session client for e-Boekhouden using cookie-based authentication."""

from __future__ import annotations

import base64
import copy
import datetime as dt
import email.utils
import hashlib
import hmac
import http.cookiejar
import json
import logging
import re
import secrets
import struct
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlparse

import httpx

logger = logging.getLogger(__name__)


def generate_totp_code(
    secret: str,
    *,
    timestamp: float | None = None,
    time_step: int = 30,
    digits: int = 6,
) -> str:
    """Generate a 6-digit RFC 6238 TOTP code from a Base32 secret."""
    normalized = "".join(secret.strip().split()).upper().rstrip("=")
    if not normalized:
        raise ValueError("TOTP secret must not be empty")
    padding = "=" * (-len(normalized) % 8)
    key = base64.b32decode(normalized + padding, casefold=True)
    counter = int((timestamp if timestamp is not None else time.time()) // time_step)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (
        10**digits
    )
    return str(code_int).zfill(digits)


REVERSE_CHARGE_BTW_CODES = frozenset({"BI_EU_INK", "BU_EU_INK", "VERL_INK"})
CLOUD_PATH_PREFIXES = (
    "h:\\",
    "h:/",
    "g:\\",
    "g:/",
    "//",
    "\\\\",
)
CLOUD_PATH_SUBSTRINGS = (
    "/library/cloudstorage/",
    "/library/mobile documents/",
    "/volumes/google drive",
    "shared drives",
    "onedrive",
    "dropbox",
)


class WebSessionError(Exception):
    """Base exception for e-Boekhouden web session client errors."""


class SessionExpiredError(WebSessionError):
    """Raised when the e-Boekhouden web session token has expired or is invalid."""


class IPVerificationRequiredError(WebSessionError):
    """Raised when e-Boekhouden blocks web login due to an unrecognized IP address."""

    code: str = "IP_VERIFICATION_REQUIRED"

    def __init__(
        self,
        message: str = (
            "e-Boekhouden web login requires IP address authorization. "
            "A verification email with an approval link/code has been dispatched to your registered address. "
            "Please click the confirmation link in the email or approve via whitelist_web_session_ip(code)."
        ),
        *,
        verification_code: str | None = None,
        verification_url: str | None = None,
    ) -> None:
        super().__init__(message)
        self.verification_code = verification_code
        self.verification_url = verification_url


class TwoFactorRequiredError(WebSessionError):
    """Raised when e-Boekhouden web login requires a 2FA verification code."""

    code: str = "TWO_FACTOR_REQUIRED"

    def __init__(
        self,
        message: str = (
            "e-Boekhouden web login requires a 2FA verification code (tweestapsverificatie). "
            "Provide the TOTP secret or pass two_factor_code to login()."
        ),
    ) -> None:
        super().__init__(message)


def _validate_local_file_path(file_path: str | Path) -> Path:
    """Enforce fail-closed local file access (reject cloud drives / UNC paths)."""
    raw_str = str(file_path).strip()
    lower_str = raw_str.lower()
    norm_slash = lower_str.replace("\\", "/")

    is_cloud_path = any(
        lower_str.startswith(prefix) for prefix in CLOUD_PATH_PREFIXES
    ) or any(sub in norm_slash for sub in CLOUD_PATH_SUBSTRINGS)

    if is_cloud_path:
        raise ValueError(
            f"Refusing to read binary file from cloud/network path '{raw_str}' "
            "(Cloud Storage Hydration Protection). "
            "Copy or stage the file in a local directory (e.g. /tmp, $TMPDIR, or C:\\Temp\\) first."
        )
    path = Path(raw_str)
    if not path.is_file():
        raise FileNotFoundError(f"Local archive upload file not found: {raw_str}")
    return path


def normalize_web_mutation_payload(
    payload: dict[str, Any], *, is_update: bool
) -> dict[str, Any]:
    """Sanitize a web mutation model payload to prevent MUT_026, MUT_112, MUT_117, and MutNr errors."""
    normalized = copy.deepcopy(payload)
    mutatie = normalized.get("mutatie")
    if not isinstance(mutatie, dict):
        return normalized

    if not is_update:
        if mutatie.get("nr") in (0, None, ""):
            mutatie.pop("nr", None)
        if not normalized.get("folderKoppelId"):
            normalized["folderKoppelId"] = -(secrets.randbelow(1_000_000_000) + 1)
    else:
        if not normalized.get("folderKoppelId") and mutatie.get("nr"):
            normalized["folderKoppelId"] = mutatie["nr"]

    soort = mutatie.get("soort")
    regels = normalized.get("mutatieRegels")
    if isinstance(regels, list):
        has_reverse_charge = False
        for row in regels:
            if not isinstance(row, dict):
                continue
            if row.get("kostenplaats") in (0, None, ""):
                row.pop("kostenplaats", None)
            if row.get("btwCode") in REVERSE_CHARGE_BTW_CODES:
                has_reverse_charge = True
            if soort in (3, 4):
                open_post = row.pop("openPostModel", None) or {}
                if not row.get("relatieId"):
                    rel_id = open_post.get("relatieId") or mutatie.get("relatieId")
                    if rel_id:
                        row["relatieId"] = rel_id
                if not row.get("factuur"):
                    factuur = open_post.get("factuur") or mutatie.get("factuur")
                    if factuur:
                        row["factuur"] = str(factuur)
                row.pop("kostenplaats", None)
        if has_reverse_charge:
            mutatie["inEx"] = "EX"

    return normalized


def parse_import_grid(raw_data: dict[str, Any]) -> list[dict[str, Any]]:
    """Transform column-indexed grid data into structured row dictionaries."""
    data_rows = raw_data.get("data", [])
    fields = [
        "id",
        "datum",
        "rekening",
        "mutDatum",
        "mutBedrag",
        "mutOmschrijving",
        "mutFactuur",
        "grootboekId",
        "opmerking",
        "hasFiles",
        "verwerkFailureReason",
    ]

    rows: list[dict[str, Any]] = []
    for item in data_rows:
        row: dict[str, Any] = {}
        for i, field in enumerate(fields):
            if i < len(item):
                row[field] = item[i]
        rows.append(row)
    return rows


def parse_gridtable_rows(raw_data: dict[str, Any]) -> list[dict[str, Any]]:
    """Transform any e-Boekhouden gridtable response into dictionaries using colMetadata."""
    if not isinstance(raw_data, dict):
        return []
    col_meta = raw_data.get("colMetadata", [])
    col_names = [
        str(col.get("name", f"col_{idx}"))
        for idx, col in enumerate(col_meta)
        if isinstance(col, dict)
    ]
    data_rows = raw_data.get("data", [])
    rows: list[dict[str, Any]] = []
    for item in data_rows:
        if not isinstance(item, list):
            continue
        row: dict[str, Any] = {}
        for idx, name in enumerate(col_names):
            if idx < len(item):
                row[name] = item[idx]
        rows.append(row)
    return rows


_ZERO_VAT_PREFIXES = (
    "VERL",
    "BI_EU",
    "BU_EU",
    "GEEN",
    "VRIJ",
    "AFST",
    "BE_IC",
    "BE_VERL",
    "BE_EXP",
    "BE_0",
)


def _vat_rate_for_code(btw_code: str | None) -> float:
    """Resolve VAT rate multiplier from an e-Boekhouden BTW code."""
    if not btw_code:
        return 0.0
    code = btw_code.strip().upper()
    if code.startswith(_ZERO_VAT_PREFIXES):
        return 0.0
    if "21" in code:
        return 0.21
    if "12" in code:
        return 0.12
    if "9" in code:
        return 0.09
    if "6" in code or code in ("LAAG_VERK", "LAAG_INK"):
        return 0.06
    return 0.0


def summarize_time_entries(
    rows: list[dict[str, Any]],
    projects_by_id: dict[int, dict[str, Any]] | None = None,
    activities_by_name: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Compute financial and hour/km totals and per-project WIP breakdown for time entries."""
    proj_map = projects_by_id or {}
    act_map = activities_by_name or {}

    total_hours = 0.0
    total_km = 0.0
    total_excl = 0.0
    total_vat = 0.0
    by_project: dict[str, dict[str, Any]] = {}

    for row in rows:
        hrs = float(row.get("aantalUren") or 0.0)
        hourly_rate = float(row.get("uurtarief") or 0.0)
        km = float(row.get("aantalKilometers") or 0.0)
        km_rate = float(row.get("kilometertarief") or 0.0)
        excl = round(hrs * hourly_rate + km * km_rate, 2)

        act_name = str(row.get("activiteit") or "")
        act_info = act_map.get(act_name, {})
        btw_code = act_info.get("btwCode")
        if not btw_code:
            proj_label = str(row.get("project") or "")
            if any(tag in act_name or tag in proj_label for tag in ("BCKE", "_EU")):
                btw_code = "BI_EU_VERK_D"
            else:
                btw_code = "HOOG_VERK_21"
        vat_rate = _vat_rate_for_code(btw_code)
        vat_amt = round(excl * vat_rate, 2)
        incl = round(excl + vat_amt, 2)

        row["amountExcl"] = excl
        row["vatCode"] = btw_code
        row["vatAmount"] = vat_amt
        row["amountIncl"] = incl

        proj_id = int(row.get("projectId") or 0)
        proj_name = str(row.get("project") or f"project_{proj_id}")
        p_meta = proj_map.get(proj_id, {})
        if p_meta.get("relatieId") and "relatieId" not in row:
            row["relatieId"] = p_meta["relatieId"]
        if p_meta.get("relatie") and "relatie" not in row:
            row["relatie"] = p_meta["relatie"]

        date_str = str(row.get("datum") or "")[:10]
        bucket = by_project.get(proj_name)
        if bucket is None:
            bucket = {
                "project_id": proj_id,
                "project": proj_name,
                "relation_id": p_meta.get("relatieId"),
                "client": p_meta.get("relatie"),
                "active": p_meta.get("actief"),
                "entry_count": 0,
                "hours": 0.0,
                "kilometers": 0.0,
                "total_excl_vat": 0.0,
                "total_vat": 0.0,
                "total_incl_vat": 0.0,
                "vat_code": btw_code,
                "date_start": date_str or None,
                "date_end": date_str or None,
            }
            by_project[proj_name] = bucket

        bucket["entry_count"] += 1
        bucket["hours"] = round(bucket["hours"] + hrs, 2)
        bucket["kilometers"] = round(bucket["kilometers"] + km, 2)
        bucket["total_excl_vat"] = round(bucket["total_excl_vat"] + excl, 2)
        bucket["total_vat"] = round(bucket["total_vat"] + vat_amt, 2)
        bucket["total_incl_vat"] = round(bucket["total_incl_vat"] + incl, 2)
        if date_str:
            if not bucket["date_start"] or date_str < bucket["date_start"]:
                bucket["date_start"] = date_str
            if not bucket["date_end"] or date_str > bucket["date_end"]:
                bucket["date_end"] = date_str

        total_hours = round(total_hours + hrs, 2)
        total_km = round(total_km + km, 2)
        total_excl = round(total_excl + excl, 2)
        total_vat = round(total_vat + vat_amt, 2)

    return {
        "entry_count": len(rows),
        "total_hours": total_hours,
        "total_kilometers": total_km,
        "total_excl_vat": total_excl,
        "total_vat": total_vat,
        "total_incl_vat": round(total_excl + total_vat, 2),
        "by_project": sorted(
            by_project.values(), key=lambda x: x["total_excl_vat"], reverse=True
        ),
    }


def build_afschrift_params(
    id: int,
    rekening: str,
    mut_datum: str,
    mut_bedrag: float,
    mut_omschrijving: str,
    mut_factuur: str = "",
    grootboek_id: int = 0,
) -> dict[str, str]:
    """Build query parameters for the /v1/api/mutatie/getmutatiebyafschrift endpoint."""
    mut_soort = "4" if mut_bedrag < 0 else "3"
    return {
        "id": str(id),
        "rekening": str(rekening),
        "mutDatum": str(mut_datum),
        "mutBedrag": f"{mut_bedrag:.2f}",
        "mutOmschrijving": str(mut_omschrijving),
        "mutFactuur": str(mut_factuur),
        "grootboekId": str(grootboek_id),
        "mutSoort": mut_soort,
    }


def parse_eb_date_dict(
    date_val: str | dict[str, Any] | dt.date | None,
    *,
    base_date: dict[str, int] | None = None,
    default_offset_days: int = 0,
) -> dict[str, int]:
    """Convert a date string (YYYY-MM-DD or DD-MM-YYYY), date, or dict to e-Boekhouden's {year, month, day} dict."""
    if isinstance(date_val, dict) and all(
        k in date_val for k in ("year", "month", "day")
    ):
        return {
            "year": int(date_val["year"]),
            "month": int(date_val["month"]),
            "day": int(date_val["day"]),
        }
    if isinstance(date_val, (dt.date, dt.datetime)):
        return {
            "year": int(date_val.year),
            "month": int(date_val.month),
            "day": int(date_val.day),
        }
    if isinstance(date_val, str) and date_val.strip():
        raw = date_val.strip()[:10]
        parts = raw.split("-")
        if len(parts) == 3:
            if len(parts[0]) == 4:
                return {
                    "year": int(parts[0]),
                    "month": int(parts[1]),
                    "day": int(parts[2]),
                }
            return {
                "year": int(parts[2]),
                "month": int(parts[1]),
                "day": int(parts[0]),
            }
        raise ValueError(
            f"Invalid date format '{date_val}'. Expected YYYY-MM-DD or DD-MM-YYYY."
        )

    if base_date:
        anchor = dt.date(
            int(base_date["year"]), int(base_date["month"]), int(base_date["day"])
        )
    else:
        anchor = dt.date.today()
    target = anchor + dt.timedelta(days=default_offset_days)
    return {
        "year": int(target.year),
        "month": int(target.month),
        "day": int(target.day),
    }


def format_eb_date_dict(date_val: Any) -> str | None:
    """Format an e-Boekhouden {year, month, day} dict or ISO string to YYYY-MM-DD."""
    if isinstance(date_val, dict) and all(
        k in date_val for k in ("year", "month", "day")
    ):
        return f"{int(date_val['year']):04d}-{int(date_val['month']):02d}-{int(date_val['day']):02d}"
    if isinstance(date_val, str) and date_val.strip():
        return date_val.strip()[:10]
    return None


def resolve_quote_status_id(
    statuses: list[dict[str, Any]],
    status_id: int | None = None,
    status: str | None = None,
) -> int:
    """Resolve an e-Boekhouden offertestatus ID by integer ID, name/substring, or default to first status."""
    if status_id is not None:
        return int(status_id)
    if status and status.strip():
        needle = status.strip().lower()
        for s in statuses:
            label = str(s.get("status") or "").lower()
            if needle == label or needle in label:
                return int(s["id"])
        raise ValueError(
            f"Unknown quote status '{status}'. Available statuses: "
            f"{[s.get('status') for s in statuses]}"
        )
    if statuses and statuses[0].get("id") is not None:
        return int(statuses[0]["id"])
    raise WebSessionError("No quote statuses (offertestatus) found in e-Boekhouden.")


def resolve_revenue_ledger_id(
    ledgers: list[dict[str, Any]],
    ledger_id: int | None = None,
    vat_code: str = "HOOG_VERK_21",
) -> int:
    """Resolve a revenue ledger ID by internal ID, ledger code (e.g. 810200), or VAT code."""
    if ledger_id is not None:
        lid = int(ledger_id)
        for gbr in ledgers:
            if int(gbr.get("id") or 0) == lid:
                return lid
            code_str = str(gbr.get("code") or "").strip().lstrip("0")
            if code_str and code_str == str(lid).lstrip("0"):
                return int(gbr["id"])
        return lid

    vc = (vat_code or "HOOG_VERK_21").upper()
    preferred_codes: tuple[str, ...]
    if "BI_EU" in vc:
        preferred_codes = ("810300", "8000", "810200")
    elif "BU_EU" in vc:
        preferred_codes = ("810400", "8000", "810200")
    elif "LAAG" in vc or "9" in vc:
        preferred_codes = ("810100", "8000", "810200")
    elif "VERL" in vc:
        preferred_codes = ("810700", "8000", "810200")
    elif "VRIJ" in vc:
        preferred_codes = ("810600", "8000", "810200")
    elif "GEEN" in vc or "NUL" in vc:
        preferred_codes = ("810500", "8000", "810200")
    else:
        preferred_codes = ("810200", "8000", "801000")

    for target_code in preferred_codes:
        for gbr in ledgers:
            code_str = str(gbr.get("code") or "").strip()
            if code_str == target_code or code_str.lstrip("0") == target_code.lstrip(
                "0"
            ):
                return int(gbr["id"])

    for gbr in ledgers:
        if str(gbr.get("code") or "").strip().startswith("8"):
            return int(gbr["id"])
    if ledgers and ledgers[0].get("id") is not None:
        return int(ledgers[0]["id"])
    raise WebSessionError("Could not resolve a default revenue ledger (grootboekId).")


def build_quote_line_payload(
    item: dict[str, Any],
    *,
    quote_id: int,
    in_ex_vat: str = "EX",
    volgorde: int = 1,
    ledgers: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Construct an e-Boekhouden offerteregel payload with automatic VAT price calculation."""
    vat_code = str(item.get("vat_code") or item.get("btwCode") or "HOOG_VERK_21")
    vat_rate = _vat_rate_for_code(vat_code)
    raw_qty = (
        item["quantity"]
        if item.get("quantity") is not None
        else (item["aantal"] if item.get("aantal") is not None else 1.0)
    )
    quantity = float(raw_qty)
    raw_unit_price = (
        item["price_per_unit"]
        if item.get("price_per_unit") is not None
        else (item["prijsExcl"] if item.get("prijsExcl") is not None else 0.0)
    )
    raw_price = float(raw_unit_price)
    is_incl = str(in_ex_vat or "EX").upper() == "IN"
    if is_incl:
        prijs_incl = round(raw_price, 2)
        prijs_excl = round(raw_price / (1.0 + vat_rate), 2) if vat_rate else prijs_incl
    else:
        prijs_excl = round(raw_price, 2)
        prijs_incl = round(raw_price * (1.0 + vat_rate), 2)

    raw_ledger = item.get("ledger_id") or item.get("grootboekId")
    ledger_id = resolve_revenue_ledger_id(
        ledgers or [],
        ledger_id=int(raw_ledger) if raw_ledger is not None else None,
        vat_code=vat_code,
    )

    payload: dict[str, Any] = {
        "id": int(item.get("id") or 0),
        "offerteId": int(quote_id),
        "aantal": quantity,
        "volgorde": int(item.get("volgorde") or volgorde),
        "omschrijving": str(item.get("description") or item.get("omschrijving") or ""),
        "prijsExcl": prijs_excl,
        "prijsIncl": prijs_incl,
        "btwCode": vat_code,
        "grootboekId": ledger_id,
        "kortingIsPerc": bool(
            item.get("discount_is_percentage", item.get("kortingIsPerc", True))
        ),
    }
    raw_unit_id = item.get("unit_id") or item.get("eenheidId")
    if raw_unit_id is not None:
        payload["eenheidId"] = int(raw_unit_id)
    if item.get("code"):
        payload["code"] = str(item["code"])[:20]
    raw_product_id = item.get("product_id") or item.get("artikelId")
    if raw_product_id is not None:
        payload["artikelId"] = int(raw_product_id)
    raw_cc_id = item.get("cost_center_id") or item.get("kostenplaatsId")
    if raw_cc_id is not None:
        payload["kostenplaatsId"] = int(raw_cc_id)
    discount = (
        item.get("discount")
        if item.get("discount") is not None
        else item.get("korting")
    )
    if discount is not None and float(discount) != 0.0:
        payload["korting"] = float(discount)
    return payload


def _extract_v1_error_message(html_text: str) -> str | None:
    """Extract explicit error message from classic V1 HTML response (<span id="ERR_MSG">)."""
    m = re.search(
        r'<span id=["\']ERR_MSG["\'][^>]*>(.*?)</span>',
        html_text,
        re.DOTALL | re.IGNORECASE,
    )
    if not m:
        return None
    raw = m.group(1)
    cleaned = re.sub(r"<[^>]+>", " ", raw)
    text = " ".join(cleaned.split()).strip()
    return text if text else None


# --------------------------------------------------------------------------- #
# Persistent Domain-Aware Cookie Jar Helpers
# --------------------------------------------------------------------------- #

_EPHEMERAL_COOKIE_PREFIXES = ("aspsessionid",)
_EXCLUDED_PERSIST_COOKIE_NAMES = frozenset({"auth-token"})


def _is_ephemeral_cookie(name: str) -> bool:
    """Return True if a cookie is an ephemeral session token excluded from persistent cookie jar."""
    low = name.strip().lower()
    if not low or low in _EXCLUDED_PERSIST_COOKIE_NAMES:
        return True
    return any(low.startswith(prefix) for prefix in _EPHEMERAL_COOKIE_PREFIXES)


def _cookie_record_key(name: str, domain: str, path: str) -> tuple[str, str, str]:
    """Build normalized dictionary key for a cookie record."""
    return (name, domain.strip().lower(), path or "/")


def _parse_set_cookie_header(
    header_val: str, *, request_host: str
) -> tuple[dict[str, Any] | None, bool]:
    """Parse a single Set-Cookie header into a structured record and deletion flag."""
    segments = [seg.strip() for seg in header_val.split(";") if seg.strip()]
    if not segments or "=" not in segments[0]:
        return None, False

    cname, cval = segments[0].split("=", 1)
    cname = cname.strip()
    cval = cval.strip()
    if not cname:
        return None, False

    domain = request_host.strip().lower()
    path = "/"
    expires: int | None = None
    secure = False
    http_only = False
    is_deleted = cval == ""
    now_ts = time.time()

    max_age_set = False
    for attr in segments[1:]:
        if "=" in attr:
            k, v = attr.split("=", 1)
            kl = k.strip().lower()
            vl = v.strip()
            if kl == "domain" and vl:
                d_norm = vl.lower()
                domain = d_norm if d_norm.startswith(".") else f".{d_norm}"
            elif kl == "path" and vl:
                path = vl
            elif kl == "max-age":
                try:
                    max_age_val = int(vl)
                    max_age_set = True
                    if max_age_val <= 0:
                        is_deleted = True
                        expires = 0
                    else:
                        expires = int(now_ts) + max_age_val
                except ValueError:
                    pass
            elif kl == "expires" and not max_age_set:
                try:
                    dt_val = email.utils.parsedate_to_datetime(vl)
                    if dt_val.tzinfo is None or dt_val.tzinfo.utcoffset(dt_val) is None:
                        dt_val = dt_val.replace(tzinfo=dt.timezone.utc)
                    exp_ts = int(dt_val.timestamp())
                    expires = exp_ts
                    if exp_ts <= now_ts:
                        is_deleted = True
                except Exception:  # nosec B110
                    pass
        else:
            flag = attr.lower()
            if flag == "secure":
                secure = True
            elif flag == "httponly":
                http_only = True

    record: dict[str, Any] = {
        "name": cname,
        "value": cval,
        "domain": domain,
        "path": path,
        "expires": expires,
        "secure": secure,
        "http_only": http_only,
    }
    return record, is_deleted


def _cookie_matches_url(
    record: dict[str, Any], target_url: str, *, now_ts: float | None = None
) -> bool:
    """Return True if a cookie record is unexpired and matches the target URL's host and path."""
    exp = record.get("expires")
    current = now_ts if now_ts is not None else time.time()
    if exp is not None and float(exp) <= current:
        return False

    parsed = urlparse(target_url)
    host = (parsed.hostname or "").lower()
    req_path = parsed.path or "/"

    dom = str(record.get("domain") or "").strip().lower()
    if dom:
        if dom.startswith("."):
            bare = dom[1:]
            if host != bare and not host.endswith(dom):
                return False
        elif host != dom:
            return False

    cpath = str(record.get("path") or "/")
    if (
        cpath != "/"
        and req_path != cpath
        and not req_path.startswith(cpath.rstrip("/") + "/")
    ):
        return False

    return True


def serialize_cookie_records(
    records: list[dict[str, Any]], *, now_ts: float | None = None
) -> str:
    """Serialize persistent, unexpired cookie records to compact JSON."""
    current = now_ts if now_ts is not None else time.time()
    kept: list[dict[str, Any]] = []
    for rec in records:
        name = str(rec.get("name") or "").strip()
        value = str(rec.get("value") or "")
        if not name or not value or _is_ephemeral_cookie(name):
            continue
        exp = rec.get("expires")
        if exp is not None and float(exp) <= current:
            continue
        kept.append(
            {
                "name": name,
                "value": value,
                "domain": str(rec.get("domain") or "").strip().lower(),
                "path": str(rec.get("path") or "/"),
                "expires": int(exp) if exp is not None else None,
                "secure": bool(rec.get("secure", False)),
                "http_only": bool(rec.get("http_only", False)),
            }
        )
    return json.dumps(kept, separators=(",", ":"), ensure_ascii=False)


def deserialize_cookie_records(
    raw: str | list[dict[str, Any]] | dict[str, str] | None,
    *,
    now_ts: float | None = None,
) -> list[dict[str, Any]]:
    """Parse cookie records from JSON string, list of cookie dicts, or flat name->value dict."""
    if not raw:
        return []
    parsed: Any = raw
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped:
            return []
        try:
            parsed = json.loads(stripped)
        except Exception as exc:
            logger.warning("Ignoring malformed serialized web session cookies: %s", exc)
            return []

    current = now_ts if now_ts is not None else time.time()
    records: list[dict[str, Any]] = []
    if isinstance(parsed, dict):
        for k, v in parsed.items():
            name = str(k).strip()
            val = str(v)
            if name and val:
                records.append(
                    {
                        "name": name,
                        "value": val,
                        "domain": "",
                        "path": "/",
                        "expires": None,
                        "secure": True,
                        "http_only": False,
                    }
                )
        return records

    if isinstance(parsed, list):
        for item in parsed:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "").strip()
            val = str(item.get("value") or "")
            if not name or not val:
                continue
            exp = item.get("expires")
            if exp is not None:
                try:
                    exp_int: int | None = int(exp)
                except (TypeError, ValueError):
                    exp_int = None
            else:
                exp_int = None
            if exp_int is not None and exp_int <= current:
                continue
            records.append(
                {
                    "name": name,
                    "value": val,
                    "domain": str(item.get("domain") or "").strip().lower(),
                    "path": str(item.get("path") or "/"),
                    "expires": exp_int,
                    "secure": bool(item.get("secure", False)),
                    "http_only": bool(item.get("http_only", False)),
                }
            )
    return records


# --------------------------------------------------------------------------- #
# Invoice Line-Item & Totals Helpers
# --------------------------------------------------------------------------- #


def _compute_invoice_item_prices(
    unit_price: float,
    vat_code: str,
    *,
    in_ex_vat: str = "EX",
) -> tuple[float, float]:
    """Return (prijsExcl, prijsIncl) rounded to 2 decimals for an invoice line item."""
    vat_rate = _vat_rate_for_code(vat_code)
    is_incl = str(in_ex_vat or "EX").upper() == "IN"
    raw = float(unit_price)
    if is_incl:
        prijs_incl = round(raw, 2)
        prijs_excl = round(raw / (1.0 + vat_rate), 2) if vat_rate else prijs_incl
    else:
        prijs_excl = round(raw, 2)
        prijs_incl = round(raw * (1.0 + vat_rate), 2) if vat_rate else prijs_excl
    return prijs_excl, prijs_incl


def _sort_invoice_items(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sort raw FactuurItem dicts deterministically by numeric volgorde."""

    def _key(entry: tuple[int, dict[str, Any]]) -> tuple[int, int]:
        pos, item = entry
        raw_volg = item.get("volgorde")
        try:
            volg = int(raw_volg) if raw_volg is not None else pos
        except (TypeError, ValueError):
            volg = pos
        return (volg, pos)

    return [item for _, item in sorted(enumerate(items), key=_key)]


def _resolve_existing_invoice_item(
    existing_items: list[dict[str, Any]],
    *,
    item_id: int | None = None,
    index: int | None = None,
    match_code: str | None = None,
) -> dict[str, Any]:
    """Locate an existing FactuurItem by ID, 0-based index, or unique item code."""
    if item_id is not None:
        target_id = int(item_id)
        for item in existing_items:
            if item.get("id") is not None and int(item["id"]) == target_id:
                return item
        raise WebSessionError(f"Invoice line item id={target_id} not found on invoice.")

    if index is not None:
        idx = int(index)
        if idx < 0 or idx >= len(existing_items):
            raise WebSessionError(
                f"Invoice line item index={idx} out of range (0..{max(0, len(existing_items) - 1)})."
            )
        return existing_items[idx]

    if match_code is not None and match_code.strip():
        needle = match_code.strip().lower()
        matches = [
            item
            for item in existing_items
            if str(item.get("code") or "").strip().lower() == needle
        ]
        if not matches:
            raise WebSessionError(
                f"No invoice line item found with code='{match_code}'."
            )
        if len(matches) > 1:
            raise WebSessionError(
                f"Multiple invoice line items match code='{match_code}'; specify 'id' or 'index' instead."
            )
        return matches[0]

    raise ValueError(
        "Each item selector must specify 'id', 'index', 'match_code', or 'code'."
    )


def build_invoice_insert_item_payload(
    item: dict[str, Any],
    *,
    invoice_id: int,
    administratie_id: int | None = None,
    in_ex_vat: str = "EX",
    volgorde: int = 0,
    temp_id: int = -1,
    ledgers: list[dict[str, Any]] | None = None,
    default_ledger_id: int | None = None,
) -> dict[str, Any]:
    """Construct a FactuurItem insert payload for PUT /v1/api/factuur/model."""
    vat_code = str(item.get("vat_code") or item.get("btw") or "HOOG_VERK_21")
    raw_qty = (
        item["quantity"]
        if item.get("quantity") is not None
        else (item["aantal"] if item.get("aantal") is not None else 1.0)
    )
    quantity = float(raw_qty)
    raw_unit_price = (
        item["price_per_unit"]
        if item.get("price_per_unit") is not None
        else (
            item["prijsIncl"]
            if str(in_ex_vat or "EX").upper() == "IN"
            and item.get("prijsIncl") is not None
            else (item["prijsExcl"] if item.get("prijsExcl") is not None else 0.0)
        )
    )
    prijs_excl, prijs_incl = _compute_invoice_item_prices(
        float(raw_unit_price), vat_code, in_ex_vat=in_ex_vat
    )

    raw_ledger = item.get("ledger_id") or item.get("grootboekId")
    if raw_ledger is not None:
        ledger_id = resolve_revenue_ledger_id(
            ledgers or [],
            ledger_id=int(raw_ledger),
            vat_code=vat_code,
        )
    elif ledgers:
        ledger_id = resolve_revenue_ledger_id(ledgers, vat_code=vat_code)
    elif default_ledger_id is not None:
        ledger_id = int(default_ledger_id)
    else:
        raise WebSessionError(
            "Could not resolve a default revenue ledger (grootboekId) for invoice line item."
        )

    resolved_volgorde = item.get("volgorde")
    volg_str = str(resolved_volgorde if resolved_volgorde is not None else volgorde)

    payload: dict[str, Any] = {
        "id": int(temp_id),
        "factuurId": int(invoice_id),
        "aantal": quantity,
        "omschrijving": str(item.get("description") or item.get("omschrijving") or ""),
        "btw": vat_code,
        "grootboekId": int(ledger_id),
        "prijsExcl": prijs_excl,
        "prijsIncl": prijs_incl,
        "volgorde": volg_str,
        "kortingIsPerc": bool(
            item.get("discount_is_percentage", item.get("kortingIsPerc", True))
        ),
    }
    if administratie_id is not None:
        payload["administratieId"] = int(administratie_id)
    if item.get("code") is not None:
        payload["code"] = str(item["code"])[:50]
    raw_product_id = item.get("product_id") or item.get("artikelId")
    if raw_product_id is not None and int(raw_product_id) > 0:
        payload["artikelId"] = int(raw_product_id)
    raw_unit_id = item.get("unit_id") or item.get("eenheidId")
    if raw_unit_id is not None and int(raw_unit_id) > 0:
        payload["eenheidId"] = int(raw_unit_id)
    raw_cc_id = (
        item.get("cost_center_id")
        if item.get("cost_center_id") is not None
        else item.get("kostenplaatsId")
    )
    if raw_cc_id is not None and int(raw_cc_id) > 0:
        payload["kostenplaatsId"] = int(raw_cc_id)
    discount = (
        item.get("discount")
        if item.get("discount") is not None
        else item.get("korting")
    )
    if discount is not None and float(discount) != 0.0:
        payload["korting"] = float(discount)
    return payload


def apply_invoice_item_patch(
    existing_item: dict[str, Any],
    patch: dict[str, Any],
    *,
    in_ex_vat: str = "EX",
    ledgers: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Apply partial updates to an existing FactuurItem dictionary, preserving untouched fields."""
    patched = copy.deepcopy(existing_item)
    if patch.get("description") is not None:
        patched["omschrijving"] = str(patch["description"])
    if patch.get("quantity") is not None:
        patched["aantal"] = float(patch["quantity"])

    new_vat = patch.get("vat_code")
    if new_vat is not None:
        patched["btw"] = str(new_vat)

    if patch.get("ledger_id") is not None:
        lid = int(patch["ledger_id"])
        patched["grootboekId"] = resolve_revenue_ledger_id(
            ledgers or [],
            ledger_id=lid,
            vat_code=str(patched.get("btw") or "HOOG_VERK_21"),
        )

    if patch.get("cost_center_id") is not None:
        cc = int(patch["cost_center_id"])
        patched["kostenplaatsId"] = cc if cc > 0 else None

    if patch.get("unit_id") is not None:
        uid = int(patch["unit_id"])
        patched["eenheidId"] = uid if uid > 0 else None

    if patch.get("product_id") is not None:
        pid = int(patch["product_id"])
        patched["artikelId"] = pid if pid > 0 else None

    has_explicit_selector = (
        patch.get("id") is not None
        or patch.get("index") is not None
        or bool(patch.get("match_code"))
    )
    if patch.get("code") is not None and has_explicit_selector:
        patched["code"] = str(patch["code"])[:50]

    if patch.get("discount") is not None:
        dval = float(patch["discount"])
        if dval == 0.0 and "korting" not in patched:
            pass
        else:
            patched["korting"] = dval

    if patch.get("discount_is_percentage") is not None:
        patched["kortingIsPerc"] = bool(patch["discount_is_percentage"])

    if patch.get("volgorde") is not None:
        patched["volgorde"] = str(patch["volgorde"])

    new_price = patch.get("price_per_unit")
    if new_price is not None or new_vat is not None:
        effective_vat = str(patched.get("btw") or "HOOG_VERK_21")
        is_incl = str(in_ex_vat or "EX").upper() == "IN"
        if new_price is not None:
            leading_price = float(new_price)
        elif is_incl:
            leading_price = float(
                patched.get("prijsIncl") or patched.get("prijsExcl") or 0.0
            )
        else:
            leading_price = float(patched.get("prijsExcl") or 0.0)
        pe, pi = _compute_invoice_item_prices(
            leading_price, effective_vat, in_ex_vat=in_ex_vat
        )
        patched["prijsExcl"] = pe
        patched["prijsIncl"] = pi
        if "prijs" in patched:
            patched["prijs"] = pi if is_incl else pe

    return patched


def recalculate_invoice_totals(
    items: list[dict[str, Any]],
    *,
    in_ex_vat: str = "EX",
) -> dict[str, float]:
    """Recalculate bedragExcl, btwLaag, btwHoog, btwHoog21, and totaal from final line items."""
    is_incl = str(in_ex_vat or "EX").upper() == "IN"
    amounts_by_rate: dict[float, float] = {}

    for item in items:
        qty = float(item.get("aantal") or 0.0)
        btw_code = str(item.get("btw") or "GEEN")
        rate = _vat_rate_for_code(btw_code)
        discount = float(item.get("korting") or 0.0)
        is_perc = bool(item.get("kortingIsPerc", True))

        if is_incl:
            unit = float(item.get("prijsIncl") or item.get("prijsExcl") or 0.0)
        else:
            unit = float(item.get("prijsExcl") or 0.0)

        line_gross = qty * unit
        if discount != 0.0:
            line_net = (
                line_gross * (1.0 - discount / 100.0)
                if is_perc
                else line_gross - discount
            )
        else:
            line_net = line_gross

        amounts_by_rate[rate] = amounts_by_rate.get(rate, 0.0) + line_net

    total_excl = 0.0
    btw_laag = 0.0
    btw_hoog = 0.0
    btw_hoog_21 = 0.0
    total_incl = 0.0

    if is_incl:
        total_incl = round(sum(amounts_by_rate.values()), 2)
        for rate, bucket_incl in amounts_by_rate.items():
            bucket_incl_r = round(bucket_incl, 2)
            bucket_excl_r = (
                round(bucket_incl_r / (1.0 + rate), 2) if rate else bucket_incl_r
            )
            bucket_vat = round(bucket_incl_r - bucket_excl_r, 2)
            total_excl += bucket_excl_r
            if 0.0 < rate < 0.15:
                btw_laag += bucket_vat
            elif rate >= 0.15:
                btw_hoog_21 += bucket_vat
        total_excl = round(total_excl, 2)
    else:
        total_excl = round(sum(amounts_by_rate.values()), 2)
        for rate, bucket_excl in amounts_by_rate.items():
            bucket_excl_r = round(bucket_excl, 2)
            bucket_vat = round(bucket_excl_r * rate, 2)
            if 0.0 < rate < 0.15:
                btw_laag += bucket_vat
            elif rate >= 0.15:
                btw_hoog_21 += bucket_vat
        total_incl = round(total_excl + btw_laag + btw_hoog + btw_hoog_21, 2)

    return {
        "bedragExcl": round(total_excl, 2),
        "btwLaag": round(btw_laag, 2),
        "btwHoog": round(btw_hoog, 2),
        "btwHoog21": round(btw_hoog_21, 2),
        "totaal": round(total_incl, 2),
    }


def plan_invoice_items_diff(
    existing_raw_items: list[dict[str, Any]],
    *,
    invoice_id: int,
    administratie_id: int | None,
    in_ex_vat: str,
    ledgers: list[dict[str, Any]] | None = None,
    items: list[dict[str, Any]] | None = None,
    replace_items: bool = True,
    add_items: list[dict[str, Any]] | None = None,
    update_items: list[dict[str, Any]] | None = None,
    delete_item_ids: list[int] | None = None,
    delete_item_codes: list[str] | None = None,
    delete_item_indices: list[int] | None = None,
) -> tuple[dict[str, list[Any]], list[dict[str, Any]]]:
    """Compute (factuurItems diff payload, final ordered item list) for PUT /v1/api/factuur/model."""
    if items is not None and any(
        x is not None
        for x in (
            add_items,
            update_items,
            delete_item_ids,
            delete_item_codes,
            delete_item_indices,
        )
    ):
        raise ValueError(
            "Cannot combine 'items' with granular 'add_items', 'update_items', or 'delete_item_*' parameters."
        )

    sorted_existing = _sort_invoice_items(existing_raw_items)
    resolved_admin_id = administratie_id
    if resolved_admin_id is None:
        for ex in sorted_existing:
            if ex.get("administratieId") is not None:
                resolved_admin_id = int(ex["administratieId"])
                break
    default_ledger_id: int | None = None
    for ex in sorted_existing:
        if ex.get("grootboekId") is not None:
            default_ledger_id = int(ex["grootboekId"])
            break

    insert_list: list[dict[str, Any]] = []
    update_by_id: dict[int, dict[str, Any]] = {}
    delete_ids: list[int] = []
    next_temp_id = -1

    if items is not None:
        if replace_items:
            if not items:
                raise ValueError("Invoice must retain at least one line item.")
            delete_ids = [
                int(ex["id"]) for ex in sorted_existing if ex.get("id") is not None
            ]
            surviving_items: list[dict[str, Any]] = []
            start_volgorde = 0
        else:
            surviving_items = [copy.deepcopy(ex) for ex in sorted_existing]
            start_volgorde = (
                max(
                    (int(ex.get("volgorde") or 0) for ex in surviving_items), default=-1
                )
                + 1
            )

        for idx, new_spec in enumerate(items):
            insert_list.append(
                build_invoice_insert_item_payload(
                    new_spec,
                    invoice_id=invoice_id,
                    administratie_id=resolved_admin_id,
                    in_ex_vat=in_ex_vat,
                    volgorde=start_volgorde + idx,
                    temp_id=next_temp_id,
                    ledgers=ledgers,
                    default_ledger_id=default_ledger_id,
                )
            )
            next_temp_id -= 1

        final_items = surviving_items + insert_list
        return (
            {
                "insert": insert_list,
                "update": [],
                "delete": delete_ids,
            },
            final_items,
        )

    # Granular delete resolution -> strictly list[int]
    delete_id_set: set[int] = set()
    for raw_id in delete_item_ids or []:
        matched = _resolve_existing_invoice_item(sorted_existing, item_id=int(raw_id))
        mid = int(matched["id"])
        if mid not in delete_id_set:
            delete_id_set.add(mid)
            delete_ids.append(mid)

    for raw_idx in delete_item_indices or []:
        matched = _resolve_existing_invoice_item(sorted_existing, index=int(raw_idx))
        mid = int(matched["id"])
        if mid not in delete_id_set:
            delete_id_set.add(mid)
            delete_ids.append(mid)

    for raw_code in delete_item_codes or []:
        matched = _resolve_existing_invoice_item(
            sorted_existing, match_code=str(raw_code)
        )
        mid = int(matched["id"])
        if mid not in delete_id_set:
            delete_id_set.add(mid)
            delete_ids.append(mid)

    # Granular patch updates
    for patch in update_items or []:
        target = _resolve_existing_invoice_item(
            sorted_existing,
            item_id=patch.get("id"),
            index=patch.get("index"),
            match_code=patch.get("match_code")
            or (
                patch.get("code")
                if patch.get("id") is None and patch.get("index") is None
                else None
            ),
        )
        tid = int(target["id"])
        if tid in delete_id_set:
            raise ValueError(
                f"Invoice line item id={tid} cannot be both updated and deleted in the same call."
            )
        if tid in update_by_id:
            raise ValueError(
                f"Duplicate update_items entry targeting invoice line item id={tid}."
            )
        update_by_id[tid] = apply_invoice_item_patch(
            target,
            patch,
            in_ex_vat=in_ex_vat,
            ledgers=ledgers,
        )

    surviving_existing: list[dict[str, Any]] = []
    for ex in sorted_existing:
        eid = int(ex["id"])
        if eid in delete_id_set:
            continue
        surviving_existing.append(
            update_by_id[eid] if eid in update_by_id else copy.deepcopy(ex)
        )

    # Re-sequence surviving volgorde cleanly when deletions occurred so ordering stays contiguous
    if delete_ids:
        for seq_idx, item_obj in enumerate(surviving_existing):
            new_volg = str(seq_idx)
            if str(item_obj.get("volgorde") or "") != new_volg:
                item_obj["volgorde"] = new_volg
                eid = int(item_obj["id"])
                update_by_id[eid] = item_obj

    start_volgorde = (
        max((int(ex.get("volgorde") or 0) for ex in surviving_existing), default=-1) + 1
        if not delete_ids
        else len(surviving_existing)
    )
    for idx, new_spec in enumerate(add_items or []):
        insert_list.append(
            build_invoice_insert_item_payload(
                new_spec,
                invoice_id=invoice_id,
                administratie_id=resolved_admin_id,
                in_ex_vat=in_ex_vat,
                volgorde=start_volgorde + idx,
                temp_id=next_temp_id,
                ledgers=ledgers,
                default_ledger_id=default_ledger_id,
            )
        )
        next_temp_id -= 1

    final_items = surviving_existing + insert_list
    if not final_items:
        raise ValueError("Invoice must retain at least one line item.")

    ordered_updates = [
        update_by_id[int(ex["id"])]
        for ex in sorted_existing
        if int(ex["id"]) in update_by_id and int(ex["id"]) not in delete_id_set
    ]
    return (
        {
            "insert": insert_list,
            "update": ordered_updates,
            "delete": delete_ids,
        },
        final_items,
    )


class _SyncAutoAuthClient:
    """Thin sync wrapper around httpx.Client that auto-authenticates on SessionExpiredError."""

    def __init__(self, owner: "WebSessionClient", inner: httpx.Client) -> None:
        self._owner = owner
        self._inner = inner

    def _call(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        if not self._owner.auth_token and self._owner.has_login_credentials():
            self._owner.login(persist_to_keyring=self._owner.persist_to_keyring)
        kwargs["headers"] = self._owner._get_headers(target_url=url)
        resp = getattr(self._inner, method)(url, **kwargs)
        if (
            self._owner._is_session_expired_response(resp)
            and self._owner.has_login_credentials()
        ):
            self._owner.login(persist_to_keyring=self._owner.persist_to_keyring)
            kwargs["headers"] = self._owner._get_headers(target_url=url)
            resp = getattr(self._inner, method)(url, **kwargs)
        return resp

    def get(self, url: str, **kwargs: Any) -> httpx.Response:
        return self._call("get", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> httpx.Response:
        return self._call("post", url, **kwargs)

    def put(self, url: str, **kwargs: Any) -> httpx.Response:
        return self._call("put", url, **kwargs)

    def delete(self, url: str, **kwargs: Any) -> httpx.Response:
        return self._call("delete", url, **kwargs)

    def close(self) -> None:
        self._inner.close()


class _AsyncAutoAuthClient:
    """Thin async wrapper around httpx.AsyncClient that auto-authenticates on SessionExpiredError."""

    def __init__(
        self,
        owner: "WebSessionClient",
        inner: httpx.AsyncClient,
        *,
        close_on_exit: bool,
    ) -> None:
        self._owner = owner
        self._inner = inner
        self._close_on_exit = close_on_exit

    async def __aenter__(self) -> "_AsyncAutoAuthClient":
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._close_on_exit:
            await self._inner.aclose()

    async def _call(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        if not self._owner.auth_token and self._owner.has_login_credentials():
            await self._owner.async_login(
                persist_to_keyring=self._owner.persist_to_keyring
            )
        kwargs["headers"] = self._owner._get_headers(target_url=url)
        resp = await getattr(self._inner, method)(url, **kwargs)
        if (
            self._owner._is_session_expired_response(resp)
            and self._owner.has_login_credentials()
        ):
            await self._owner.async_login(
                persist_to_keyring=self._owner.persist_to_keyring
            )
            kwargs["headers"] = self._owner._get_headers(target_url=url)
            resp = await getattr(self._inner, method)(url, **kwargs)
        return resp

    async def get(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self._call("get", url, **kwargs)

    async def post(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self._call("post", url, **kwargs)

    async def put(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self._call("put", url, **kwargs)

    async def delete(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self._call("delete", url, **kwargs)


class WebSessionClient:
    """Client for e-Boekhouden web session API (secure20 / secure)."""

    def __init__(
        self,
        auth_token: str | None = None,
        base_url: str = "https://secure20.e-boekhouden.nl",
        timeout: float = 30.0,
        http_client: httpx.Client | None = None,
        async_http_client: httpx.AsyncClient | None = None,
        username: str | None = None,
        password: str | None = None,
        totp_secret: str | None = None,
        keyring_service_name: str = "eboekhouden_mcp",
        persist_to_keyring: bool = False,
        proxy: str | None = None,
        auto_whitelist_on_ip_challenge: bool = True,
        imap_server: str | None = None,
        imap_username: str | None = None,
        imap_password: str | None = None,
        cookies: dict[str, str] | list[dict[str, Any]] | str | None = None,
    ) -> None:
        import os

        self.auth_token = auth_token.strip() if auth_token else ""
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self._http = http_client
        self._async_http = async_http_client
        self.username = username.strip() if username else ""
        self.password = password.strip() if password else ""
        self.totp_secret = totp_secret.strip() if totp_secret else ""
        self.keyring_service_name = keyring_service_name
        self.persist_to_keyring = persist_to_keyring
        self.proxy = (
            proxy.strip()
            if proxy
            else (os.environ.get("EBOEKHOUDEN_MCP_WEB_PROXY") or "").strip() or None
        )
        self.auto_whitelist_on_ip_challenge = (
            auto_whitelist_on_ip_challenge
            if auto_whitelist_on_ip_challenge is not None
            else (
                os.environ.get("EBOEKHOUDEN_MCP_AUTO_WHITELIST_IP", "true").lower()
                in ("true", "1", "yes")
            )
        )
        self.imap_server = imap_server
        self.imap_username = imap_username
        self.imap_password = imap_password
        self._cookie_records: dict[tuple[str, str, str], dict[str, Any]] = {}
        self.cookies: dict[str, str] = {}
        self._last_persisted_cookies_json: str = ""
        if cookies:
            self.set_cookies(cookies)

    def set_cookies(
        self,
        cookies: dict[str, str] | list[dict[str, Any]] | str | None,
    ) -> None:
        """Load structured or flat cookies into the domain-aware cookie jar."""
        records = deserialize_cookie_records(cookies)
        for rec in records:
            key = _cookie_record_key(rec["name"], rec["domain"], rec["path"])
            self._cookie_records[key] = rec
            self.cookies[rec["name"]] = rec["value"]

    def export_cookies_json(self) -> str:
        """Serialize persistent unexpired cookies to compact JSON."""
        return serialize_cookie_records(self._all_cookie_records())

    def _all_cookie_records(self) -> list[dict[str, Any]]:
        """Combine structured cookie records with any manually added flat self.cookies entries."""
        records = list(self._cookie_records.values())
        known_names = {rec["name"] for rec in records}
        for k, v in self.cookies.items():
            if k and v and k not in known_names:
                records.append(
                    {
                        "name": k,
                        "value": v,
                        "domain": "",
                        "path": "/",
                        "expires": None,
                        "secure": True,
                        "http_only": False,
                    }
                )
        return records

    def _rebuild_flat_cookies(self) -> None:
        """Refresh flat self.cookies dictionary from active domain-aware cookie records."""
        now_ts = time.time()
        flat: dict[str, str] = {}
        expired_keys: list[tuple[str, str, str]] = []
        for key, rec in self._cookie_records.items():
            exp = rec.get("expires")
            if exp is not None and float(exp) <= now_ts:
                expired_keys.append(key)
                continue
            flat[rec["name"]] = rec["value"]
        for key in expired_keys:
            self._cookie_records.pop(key, None)
        self.cookies = flat

    def _build_httpx_cookies(self) -> httpx.Cookies:
        """Build an httpx.Cookies jar populated with all unexpired domain-scoped cookies."""
        jar = httpx.Cookies()
        self._populate_httpx_cookies(jar)
        return jar

    def _populate_httpx_cookies(self, jar: httpx.Cookies) -> None:
        """Populate an existing httpx.Cookies jar with all active cookie records."""
        now_ts = time.time()
        for rec in self._all_cookie_records():
            name = rec["name"]
            if name == "auth-token":
                continue
            exp = rec.get("expires")
            if exp is not None and float(exp) <= now_ts:
                continue
            domain = str(rec.get("domain") or "").strip().lower()
            path = str(rec.get("path") or "/")
            cookie_obj = http.cookiejar.Cookie(
                version=0,
                name=name,
                value=rec["value"],
                port=None,
                port_specified=False,
                domain=domain,
                domain_specified=bool(domain),
                domain_initial_dot=domain.startswith("."),
                path=path,
                path_specified=True,
                secure=bool(rec.get("secure", False)),
                expires=int(exp) if exp is not None else None,
                discard=exp is None,
                comment=None,
                comment_url=None,
                rest={"HttpOnly": ""} if rec.get("http_only") else {},
                rfc2109=False,
            )
            jar.jar.set_cookie(cookie_obj)

    def _sync_from_httpx_cookies(self, jar: httpx.Cookies) -> None:
        """Synchronize cookies captured by an httpx.Cookies jar back into self._cookie_records."""
        now_ts = time.time()
        for c in jar.jar:
            if not c.name:
                continue
            if c.expires is not None and c.expires <= now_ts:
                key = _cookie_record_key(c.name, c.domain or "", c.path or "/")
                self._cookie_records.pop(key, None)
                continue
            if not c.value:
                continue
            domain = (c.domain or "").strip().lower()
            if c.domain_initial_dot and domain and not domain.startswith("."):
                domain = f".{domain}"
            path = c.path or "/"
            rec: dict[str, Any] = {
                "name": c.name,
                "value": c.value,
                "domain": domain,
                "path": path,
                "expires": int(c.expires) if c.expires is not None else None,
                "secure": bool(c.secure),
                "http_only": "HttpOnly" in getattr(c, "_rest", {}),
            }
            self._cookie_records[_cookie_record_key(c.name, domain, path)] = rec
        self._rebuild_flat_cookies()

    def _get_cookie_for_url(self, name: str, target_url: str) -> str:
        """Resolve the most specific unexpired cookie value matching name and target_url."""
        now_ts = time.time()
        candidates: list[tuple[int, dict[str, Any]]] = []
        for rec in self._all_cookie_records():
            if rec["name"] != name:
                continue
            if _cookie_matches_url(rec, target_url, now_ts=now_ts):
                dom = str(rec.get("domain") or "")
                specificity = (
                    2 if (dom and not dom.startswith(".")) else (1 if dom else 0)
                )
                candidates.append((specificity, rec))
        if not candidates:
            return ""
        candidates.sort(key=lambda item: item[0], reverse=True)
        return str(candidates[0][1]["value"])

    def _persist_cookies(self, *, persist_to_keyring: bool | None = None) -> None:
        """Persist non-ephemeral cookies to OS Keyring when persistence is enabled."""
        should_persist = (
            self.persist_to_keyring
            if persist_to_keyring is None
            else bool(persist_to_keyring)
        )
        if not should_persist:
            return
        serialized = self.export_cookies_json()
        if serialized == "[]" or serialized == self._last_persisted_cookies_json:
            return
        try:
            from eboekhouden_mcp.config import set_keyring_secret

            set_keyring_secret(
                self.keyring_service_name, "web_session_cookies", serialized
            )
            self._last_persisted_cookies_json = serialized
        except Exception:  # nosec B110
            pass

    def set_token(self, token: str) -> None:
        """Update the web session auth token."""
        self.auth_token = token.strip()

    def set_credentials(
        self,
        username: str | None = None,
        password: str | None = None,
        totp_secret: str | None = None,
    ) -> None:
        """Update the web session login credentials used for automatic token refresh."""
        if username is not None:
            self.username = username.strip()
        if password is not None:
            self.password = password.strip()
        if totp_secret is not None:
            self.totp_secret = totp_secret.strip()

    def has_login_credentials(self) -> bool:
        """Return True if both username and password are available for auto-login."""
        return bool(self.username and self.password)

    def _build_login_payload(
        self,
        username: str | None = None,
        password: str | None = None,
        two_factor_code: str | None = None,
    ) -> dict[str, str]:
        resolved_user = (username if username is not None else self.username).strip()
        resolved_pass = (password if password is not None else self.password).strip()
        if not resolved_user or not resolved_pass:
            raise WebSessionError(
                "Web session login requires both username and password. "
                "Store them in keyring via --set-web-credentials or set "
                "EBOEKHOUDEN_MCP_WEB_USERNAME and EBOEKHOUDEN_MCP_WEB_PASSWORD."
            )
        resolved_code = ""
        if two_factor_code is not None:
            resolved_code = two_factor_code.strip()
        elif self.totp_secret:
            resolved_code = generate_totp_code(self.totp_secret)
        return {
            "username": resolved_user,
            "password": resolved_pass,
            "twoFactorCode": resolved_code,
        }

    def _v1_login_url(self) -> str:
        """Resolve the classic V1 login endpoint URL (e.g. https://secure.e-boekhouden.nl/bh/inloggen.asp)."""
        if "secure20." in self.base_url:
            v1_base = self.base_url.replace("secure20.", "secure.")
        elif "accept20." in self.base_url:
            v1_base = self.base_url.replace("accept20.", "accept.")
        else:
            v1_base = self.base_url
        return f"{v1_base.rstrip('/')}/bh/inloggen.asp"

    @staticmethod
    def _extract_v1_login_fields(
        html_text: str, response: httpx.Response
    ) -> tuple[str, str]:
        """Extract txtFormCheck CSRF token and SRVRID cookie from GET /bh/inloggen.asp."""
        m = re.search(
            r'name=["\']txtFormCheck["\']\s+value=["\']([^"\']+)["\']', html_text
        )
        if not m:
            m = re.search(
                r'value=["\']([^"\']+)["\']\s+name=["\']txtFormCheck["\']', html_text
            )
        form_check = m.group(1) if m else ""
        srvrid = response.cookies.get("SRVRID") or ""
        if not srvrid:
            for sc in response.headers.get_list("set-cookie"):
                sm = re.search(r"SRVRID=([^;\s]+)", sc)
                if sm:
                    srvrid = sm.group(1)
                    break
        return form_check, srvrid

    @staticmethod
    def _extract_auth_token_from_response(response: httpx.Response) -> str | None:
        """Extract auth-token JWT from Set-Cookie headers, response cookies, or JSON body."""
        all_resps = list(getattr(response, "history", []) or []) + [response]
        for r in reversed(all_resps):
            try:
                tok = r.cookies.get("auth-token")
                if tok and tok.strip():
                    return tok.strip()
            except Exception:  # nosec B110
                pass
            for sc in r.headers.get_list("set-cookie"):
                m = re.search(r"auth-token=([^;\s]+)", sc)
                if m and m.group(1).strip():
                    return m.group(1).strip()
        if response.status_code in (200, 201):
            try:
                data = response.json()
                if isinstance(data, dict) and isinstance(data.get("token"), str):
                    tok = data["token"].strip()
                    if tok:
                        return tok
            except Exception:  # nosec B110
                pass
        return None

    def _persist_token(self, token: str, *, persist_to_keyring: bool) -> str:
        clean_token = token.strip()
        self.set_token(clean_token)
        if persist_to_keyring:
            try:
                from eboekhouden_mcp.config import set_keyring_secret

                set_keyring_secret(
                    self.keyring_service_name, "web_session_token", clean_token
                )
            except Exception:  # nosec B110
                pass
        return clean_token

    def _parse_login_response(
        self, response: httpx.Response, *, persist_to_keyring: bool
    ) -> str:
        self._update_cookies_from_response(
            response, persist_to_keyring=persist_to_keyring
        )
        cookie_or_json_token = self._extract_auth_token_from_response(response)
        if cookie_or_json_token:
            return self._persist_token(
                cookie_or_json_token, persist_to_keyring=persist_to_keyring
            )

        body = response.text
        lower_body = body.lower()

        # 1. Check for lockout
        if "lockout" in lower_body:
            mins_val = None
            if response.status_code not in (200, 201):
                try:
                    err_data = response.json()
                    if (
                        isinstance(err_data, dict)
                        and err_data.get("errorType") == "Lockout"
                    ):
                        mins_val = err_data.get("lockoutMinutes")
                except Exception:  # nosec B110
                    pass
            if mins_val is None:
                m_lock = re.search(r"(\d+)\s*(?:minuten|minute)", body, re.IGNORECASE)
                mins_val = m_lock.group(1) if m_lock else "15"
            raise WebSessionError(
                f"e-Boekhouden login locked out for {mins_val} minute(s)."
            )

        # 2. Check for explicit IP verification challenge in JSON responses
        json_data: dict[str, Any] | None = None
        try:
            parsed = response.json()
            if isinstance(parsed, dict):
                json_data = parsed
        except Exception:  # nosec B110
            pass

        if json_data is not None:
            err_type = str(json_data.get("errorType") or "").lower()
            msg = str(json_data.get("message") or "")
            code_val = str(json_data.get("code") or "").upper()
            if (
                err_type
                in (
                    "ip_verification",
                    "unauthorized_ip",
                    "ipverification",
                    "ipchallenge",
                    "ip_not_whitelisted",
                )
                or code_val
                in (
                    "IP_VERIFICATION_REQUIRED",
                    "NEW_IP",
                    "SECURITY_IP",
                    "IP_NOT_WHITELISTED",
                )
                or any(
                    k in msg.lower()
                    for k in (
                        "ip-adres",
                        "nieuw ip",
                        "onbekend ip",
                        "whitelist",
                        "verifieer uw ip",
                        "bevestig uw ip",
                    )
                )
                or json_data.get("requiresIpVerification") is True
                or json_data.get("whitelistRequired") is True
            ):
                raise IPVerificationRequiredError(
                    f"e-Boekhouden web login requires IP address authorization: {msg or 'unrecognized IP address'}. "
                    "A verification email with an approval link/code has been dispatched to your registered address. "
                    "Please click the verification link or approve the code via whitelist_web_session_ip(code)."
                )
            if (
                err_type in ("two_factor", "twofactor", "2fa", "tfa")
                or code_val in ("TWO_FACTOR_REQUIRED", "2FA_REQUIRED", "OTP_REQUIRED")
                or json_data.get("requiresTwoFactor") is True
            ):
                raise TwoFactorRequiredError(
                    f"e-Boekhouden web login requires 2FA verification: {msg or 'two-factor authentication required'}."
                )

        # 3. Check for explicit IP challenge in HTML / text responses
        v1_err = _extract_v1_error_message(body)
        ip_challenge_patterns = (
            "ip-adres",
            "onbekend ip",
            "nieuw ip",
            "login-whitelist",
            "bevestig uw ip",
            "verifieer uw ip",
            "ongeautoriseerd ip",
            "locatie die we nog niet kennen",
            "vanaf een locatie die we",
            "bevestigen dat jij het bent",
            "bevestigen dat u het bent",
        )
        if any(k in lower_body for k in ip_challenge_patterns) or (
            v1_err and any(k in v1_err.lower() for k in ip_challenge_patterns)
        ):
            err_detail = v1_err or "Nieuw of onbekend IP-adres/locatie gedetecteerd"
            raise IPVerificationRequiredError(
                f"e-Boekhouden web login blocked ({err_detail}). "
                "A verification email with an authorization link has been sent to your registered address. "
                "Approve the IP address by clicking the email link or passing the code to whitelist_web_session_ip(code)."
            )

        # 4. Check for 2FA in HTML
        if "tweestapsverificatie" in lower_body or "app-two-factor-form" in lower_body:
            raise TwoFactorRequiredError(
                "e-Boekhouden web login requires 2FA verification code (tweestapsverificatie)."
            )

        # 5. Handle non-200 responses
        if response.status_code not in (200, 201):
            if json_data is not None:
                err_text = str(
                    json_data.get("message")
                    or json_data.get("code")
                    or json_data.get("errorType")
                    or ""
                ).strip()
                if err_text:
                    if (
                        "onjuist" in err_text.lower()
                        or "gebruikersnaam" in err_text.lower()
                    ):
                        raise WebSessionError(
                            f"e-Boekhouden web login failed: {err_text} "
                            "(Note: If logging in from a new IP address or location for the first time in 30 days, "
                            "e-Boekhouden may block access and dispatch an email verification link to authorize this IP address. "
                            "Check your email for an IP confirmation message and approve the link or code before retrying.)"
                        )
                    raise WebSessionError(f"e-Boekhouden web login failed: {err_text}")
            raise WebSessionError(
                f"e-Boekhouden web login failed (HTTP {response.status_code}): {body[:200]}"
            )

        # 6. For 200/201 responses:
        # Check classic V1 ERR_MSG container (avoids false-positive matches on harmless footer links)
        if v1_err:
            if "onjuist" in v1_err.lower() or "gebruikersnaam" in v1_err.lower():
                raise WebSessionError(
                    f"e-Boekhouden web login failed: {v1_err}. "
                    "(Note: If logging in from a new IP address or location for the first time in 30 days, "
                    "e-Boekhouden may block access and dispatch an email verification link to authorize this IP address. "
                    "Check your email for an IP confirmation message and approve the link or code before retrying.)"
                )
            raise WebSessionError(f"e-Boekhouden web login failed: {v1_err}")

        # Check JSON response token
        if json_data is not None:
            token = json_data.get("token")
            if not isinstance(token, str) or not token.strip():
                raise WebSessionError(
                    "e-Boekhouden web login response did not contain a valid token."
                )
            return self._persist_token(token, persist_to_keyring=persist_to_keyring)

        # If HTML form returned without auth token
        if 'id="txtEmail"' in body or 'name="txtEmail"' in body:
            raise WebSessionError(
                "e-Boekhouden web login failed: login form returned without an authentication token. "
                "(Note: If logging in from a new IP address or location for the first time in 30 days, "
                "e-Boekhouden may block access and dispatch an email verification link to authorize this IP address. "
                "Check your email for an IP confirmation message.)"
            )

        raise WebSessionError(f"Failed to parse login response JSON: {body[:200]}")

    def _prepare_v1_login_request(
        self,
        client_cookies: Any,
        v1_url: str,
    ) -> tuple[dict[str, str], dict[str, str]]:
        """Prepare GET and POST headers for /bh/inloggen.asp while preserving domain cookies."""
        ua = self._get_headers(target_url=v1_url)["user-agent"]
        get_headers = {
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "User-Agent": ua,
        }
        post_headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            "Referer": v1_url,
            "User-Agent": ua,
        }
        if isinstance(client_cookies, httpx.Cookies):
            self._populate_httpx_cookies(client_cookies)
        else:
            cookie_hdr = self._get_headers(target_url=v1_url).get("Cookie")
            if cookie_hdr:
                get_headers["Cookie"] = cookie_hdr
                post_headers["Cookie"] = cookie_hdr
        return get_headers, post_headers

    def _build_v1_login_form_data(
        self,
        get_resp: httpx.Response,
        v1_url: str,
        username: str,
        password: str,
        two_factor_code: str,
    ) -> dict[str, str]:
        """Build classic V1 POST form payload with txtFormCheck and host-scoped SRVRID."""
        form_check, srvrid = self._extract_v1_login_fields(get_resp.text, get_resp)
        resolved_srvrid = (
            srvrid
            or self._get_cookie_for_url("SRVRID", v1_url)
            or self.cookies.get("SRVRID", "")
        )
        form_data = {
            "txtEmail": username,
            "txtWachtwoord": password,
            "submit1": "Inloggen",
            "txtFormCheck": form_check,
            "FP": "2557579786",
            "XSRVX": resolved_srvrid,
        }
        if two_factor_code:
            form_data["txt2FA"] = two_factor_code
            form_data["txtCode"] = two_factor_code
        return form_data

    def _login_via_v1_session(
        self,
        client: httpx.Client,
        username: str,
        password: str,
        two_factor_code: str = "",
        *,
        persist_to_keyring: bool,
    ) -> str:
        """Authenticate via classic V1 hybrid login (GET + POST /bh/inloggen.asp) to mint auth-token JWT."""
        v1_url = self._v1_login_url()
        get_headers, post_headers = self._prepare_v1_login_request(
            getattr(client, "cookies", None), v1_url
        )
        get_resp = client.get(v1_url, headers=get_headers)
        if isinstance(getattr(client, "cookies", None), httpx.Cookies):
            self._sync_from_httpx_cookies(client.cookies)
        self._update_cookies_from_response(get_resp, persist_to_keyring=False)
        form_data = self._build_v1_login_form_data(
            get_resp, v1_url, username, password, two_factor_code
        )
        if not isinstance(getattr(client, "cookies", None), httpx.Cookies):
            cookie_hdr = self._get_headers(target_url=v1_url).get("Cookie")
            if cookie_hdr:
                post_headers["Cookie"] = cookie_hdr
        post_resp = client.post(
            f"{v1_url}?LOGIN=1",
            data=form_data,
            headers=post_headers,
        )
        if isinstance(getattr(client, "cookies", None), httpx.Cookies):
            self._sync_from_httpx_cookies(client.cookies)
        return self._parse_login_response(
            post_resp, persist_to_keyring=persist_to_keyring
        )

    async def _async_login_via_v1_session(
        self,
        client: httpx.AsyncClient,
        username: str,
        password: str,
        two_factor_code: str = "",
        *,
        persist_to_keyring: bool,
    ) -> str:
        """Async version of classic V1 hybrid login (GET + POST /bh/inloggen.asp)."""
        v1_url = self._v1_login_url()
        get_headers, post_headers = self._prepare_v1_login_request(
            getattr(client, "cookies", None), v1_url
        )
        get_resp = await client.get(v1_url, headers=get_headers)
        if isinstance(getattr(client, "cookies", None), httpx.Cookies):
            self._sync_from_httpx_cookies(client.cookies)
        self._update_cookies_from_response(get_resp, persist_to_keyring=False)
        form_data = self._build_v1_login_form_data(
            get_resp, v1_url, username, password, two_factor_code
        )
        if not isinstance(getattr(client, "cookies", None), httpx.Cookies):
            cookie_hdr = self._get_headers(target_url=v1_url).get("Cookie")
            if cookie_hdr:
                post_headers["Cookie"] = cookie_hdr
        post_resp = await client.post(
            f"{v1_url}?LOGIN=1",
            data=form_data,
            headers=post_headers,
        )
        if isinstance(getattr(client, "cookies", None), httpx.Cookies):
            self._sync_from_httpx_cookies(client.cookies)
        return self._parse_login_response(
            post_resp, persist_to_keyring=persist_to_keyring
        )

    def login(
        self,
        username: str | None = None,
        password: str | None = None,
        two_factor_code: str | None = None,
        *,
        persist_to_keyring: bool | None = None,
        auto_whitelist: bool = True,
    ) -> str:
        """Authenticate against e-Boekhouden web session and update self.auth_token."""
        payload = self._build_login_payload(username, password, two_factor_code)
        should_persist = (
            self.persist_to_keyring
            if persist_to_keyring is None
            else bool(persist_to_keyring)
        )
        url = f"{self.base_url}/v1/api/auth/login"
        headers = {
            k: v
            for k, v in self._get_headers(target_url=url).items()
            if k not in ("Authorization", "Cookie")
        }
        try:
            if self._http is not None:
                if isinstance(getattr(self._http, "cookies", None), httpx.Cookies):
                    self._populate_httpx_cookies(self._http.cookies)
                resp = self._http.post(url, json=payload, headers=headers)
                if isinstance(getattr(self._http, "cookies", None), httpx.Cookies):
                    self._sync_from_httpx_cookies(self._http.cookies)
                if resp.status_code >= 500:
                    return self._login_via_v1_session(
                        self._http,
                        payload["username"],
                        payload["password"],
                        payload.get("twoFactorCode", ""),
                        persist_to_keyring=should_persist,
                    )
                return self._parse_login_response(
                    resp, persist_to_keyring=should_persist
                )

            with httpx.Client(
                cookies=self._build_httpx_cookies(),
                follow_redirects=True,
                timeout=self.timeout,
                proxy=self.proxy,
            ) as client:
                return self._login_via_v1_session(
                    client,
                    payload["username"],
                    payload["password"],
                    payload.get("twoFactorCode", ""),
                    persist_to_keyring=should_persist,
                )
        except IPVerificationRequiredError as exc:
            if not auto_whitelist or not self.auto_whitelist_on_ip_challenge:
                raise
            logger.info(
                "e-Boekhouden IP verification required. Attempting autonomous email whitelisting..."
            )
            from eboekhouden_mcp.web_session.email_whitelist import (
                poll_for_whitelist_code,
            )

            code_or_url = poll_for_whitelist_code(
                imap_server=self.imap_server,
                username=self.imap_username,
                password=self.imap_password,
                timeout_seconds=35.0,
            )
            if not code_or_url:
                logger.warning(
                    "Auto-whitelist timed out waiting for verification email."
                )
                raise exc

            logger.info(
                "Extracted IP verification link/code from email: %s. Authorizing IP...",
                code_or_url,
            )
            wl_result = self.whitelist_ip(code_or_url)
            if wl_result.get("auth_token"):
                return self._persist_token(
                    str(wl_result["auth_token"]), persist_to_keyring=should_persist
                )
            self.auth_token = ""  # nosec B105
            return self.login(
                payload["username"],
                payload["password"],
                payload.get("twoFactorCode"),
                persist_to_keyring=should_persist,
                auto_whitelist=False,
            )

    async def async_login(
        self,
        username: str | None = None,
        password: str | None = None,
        two_factor_code: str | None = None,
        *,
        persist_to_keyring: bool | None = None,
        auto_whitelist: bool = True,
    ) -> str:
        """Async version of e-Boekhouden web session login."""
        payload = self._build_login_payload(username, password, two_factor_code)
        should_persist = (
            self.persist_to_keyring
            if persist_to_keyring is None
            else bool(persist_to_keyring)
        )
        url = f"{self.base_url}/v1/api/auth/login"
        headers = {
            k: v
            for k, v in self._get_headers(target_url=url).items()
            if k not in ("Authorization", "Cookie")
        }
        try:
            if self._async_http is not None:
                if isinstance(
                    getattr(self._async_http, "cookies", None), httpx.Cookies
                ):
                    self._populate_httpx_cookies(self._async_http.cookies)
                resp = await self._async_http.post(url, json=payload, headers=headers)
                if isinstance(
                    getattr(self._async_http, "cookies", None), httpx.Cookies
                ):
                    self._sync_from_httpx_cookies(self._async_http.cookies)
                if resp.status_code >= 500:
                    return await self._async_login_via_v1_session(
                        self._async_http,
                        payload["username"],
                        payload["password"],
                        payload.get("twoFactorCode", ""),
                        persist_to_keyring=should_persist,
                    )
                return self._parse_login_response(
                    resp, persist_to_keyring=should_persist
                )

            async with httpx.AsyncClient(
                cookies=self._build_httpx_cookies(),
                follow_redirects=True,
                timeout=self.timeout,
                proxy=self.proxy,
            ) as client:
                return await self._async_login_via_v1_session(
                    client,
                    payload["username"],
                    payload["password"],
                    payload.get("twoFactorCode", ""),
                    persist_to_keyring=should_persist,
                )
        except IPVerificationRequiredError as exc:
            if not auto_whitelist or not self.auto_whitelist_on_ip_challenge:
                raise
            logger.info(
                "e-Boekhouden IP verification required. Attempting autonomous email whitelisting..."
            )
            from eboekhouden_mcp.web_session.email_whitelist import (
                async_poll_for_whitelist_code,
            )

            code_or_url = await async_poll_for_whitelist_code(
                imap_server=self.imap_server,
                username=self.imap_username,
                password=self.imap_password,
                timeout_seconds=35.0,
            )
            if not code_or_url:
                logger.warning(
                    "Auto-whitelist timed out waiting for verification email."
                )
                raise exc

            logger.info(
                "Extracted IP verification link/code from email: %s. Authorizing IP...",
                code_or_url,
            )
            wl_result = await self.async_whitelist_ip(code_or_url)
            if wl_result.get("auth_token"):
                return self._persist_token(
                    str(wl_result["auth_token"]), persist_to_keyring=should_persist
                )
            self.auth_token = ""  # nosec B105
            return await self.async_login(
                payload["username"],
                payload["password"],
                payload.get("twoFactorCode"),
                persist_to_keyring=should_persist,
                auto_whitelist=False,
            )

    @staticmethod
    def _extract_whitelist_code(code_or_url: str) -> str:
        """Extract verification code from a raw code or confirmation URL."""
        raw = str(code_or_url).strip()
        if not raw:
            raise ValueError("Verification code or confirmation URL must not be empty.")
        m = re.search(r"[?&]code=([^&\s#]+)", raw)
        if m:
            return m.group(1).strip()
        return raw.strip("'\"")

    def _update_cookies_from_response(
        self,
        response: httpx.Response,
        *,
        persist_to_keyring: bool | None = None,
    ) -> None:
        """Extract cookies from response and Set-Cookie headers into domain-aware jar."""
        default_host = (urlparse(self.base_url).hostname or "").strip().lower()
        all_resps = list(getattr(response, "history", []) or []) + [response]
        for r in all_resps:
            try:
                req = r.request
            except RuntimeError:
                req = None
            req_host = (
                (urlparse(str(req.url)).hostname or default_host).strip().lower()
                if req is not None
                else default_host
            )
            parsed_names: set[str] = set()
            for sc in r.headers.get_list("set-cookie"):
                rec, is_deleted = _parse_set_cookie_header(sc, request_host=req_host)
                if rec is None:
                    continue
                parsed_names.add(rec["name"])
                key = _cookie_record_key(rec["name"], rec["domain"], rec["path"])
                if is_deleted:
                    self._cookie_records.pop(key, None)
                    # Also remove any unscoped legacy record for the same name
                    self._cookie_records.pop(
                        _cookie_record_key(rec["name"], "", "/"), None
                    )
                else:
                    self._cookie_records[key] = rec
            try:
                for k, v in r.cookies.items():
                    if k and v and k not in parsed_names:
                        rec = {
                            "name": k,
                            "value": v,
                            "domain": req_host,
                            "path": "/",
                            "expires": None,
                            "secure": True,
                            "http_only": False,
                        }
                        self._cookie_records[_cookie_record_key(k, req_host, "/")] = rec
            except Exception:  # nosec B110
                pass

        self._rebuild_flat_cookies()
        self._persist_cookies(persist_to_keyring=persist_to_keyring)

    @staticmethod
    def _parse_whitelist_body(response: httpx.Response, code: str) -> dict[str, Any]:
        """Validate response status and message from POST /v1/api/loginwhitelist/whitelist."""
        body = response.text.strip().strip('"')
        if response.status_code in (200, 201):
            if "Success" in body:
                return {
                    "success": True,
                    "status": "Success",
                    "code": code,
                    "message": "Bedankt voor de bevestiging. Vanaf nu kun je inloggen vanaf dit IP-adres.",
                }
            if "Already whitelisted" in body:
                return {
                    "success": True,
                    "status": "Already whitelisted",
                    "code": code,
                    "message": "Je IP-adres is al toegevoegd aan de whitelist.",
                }
            if "Code invalid" in body or "invalid" in body.lower():
                raise WebSessionError(
                    "The IP verification code is invalid or has expired. "
                    "Please initiate a new login or action to receive a fresh verification link from e-Boekhouden."
                )
            raise WebSessionError(f"IP whitelist failed: {body[:200]}")
        raise WebSessionError(
            f"IP whitelist request failed (HTTP {response.status_code}): {body[:200]}"
        )

    def _handle_whitelist_response(
        self, response: httpx.Response, code: str
    ) -> dict[str, Any]:
        """Parse response from POST /v1/api/loginwhitelist/whitelist and auto-login."""
        self._update_cookies_from_response(
            response, persist_to_keyring=self.persist_to_keyring
        )
        result = self._parse_whitelist_body(response, code)
        if self.has_login_credentials():
            try:
                fresh_token = self.login(
                    persist_to_keyring=self.persist_to_keyring,
                    auto_whitelist=False,
                )
                result["auto_login"] = True
                result["auth_token"] = fresh_token
            except Exception as exc:
                logger.warning("Auto-login after IP whitelist failed: %s", exc)
                result["auto_login"] = False
        return result

    async def _async_handle_whitelist_response(
        self, response: httpx.Response, code: str
    ) -> dict[str, Any]:
        """Async version of _handle_whitelist_response."""
        self._update_cookies_from_response(
            response, persist_to_keyring=self.persist_to_keyring
        )
        result = self._parse_whitelist_body(response, code)
        if self.has_login_credentials():
            try:
                fresh_token = await self.async_login(
                    persist_to_keyring=self.persist_to_keyring,
                    auto_whitelist=False,
                )
                result["auto_login"] = True
                result["auth_token"] = fresh_token
            except Exception as exc:
                logger.warning("Auto-login after IP whitelist failed: %s", exc)
                result["auto_login"] = False
        return result

    def whitelist_ip(self, code_or_url: str) -> dict[str, Any]:
        """Authorize the current IP address using the verification code or approval link sent by e-Boekhouden."""
        code = self._extract_whitelist_code(code_or_url)
        url = f"{self.base_url}/v1/api/loginwhitelist/whitelist"
        headers = {
            k: v
            for k, v in self._get_headers(target_url=url).items()
            if k not in ("Authorization", "Cookie")
        }
        if self._http is not None:
            if isinstance(getattr(self._http, "cookies", None), httpx.Cookies):
                self._populate_httpx_cookies(self._http.cookies)
            resp = self._http.post(url, params={"code": code}, headers=headers)
            if isinstance(getattr(self._http, "cookies", None), httpx.Cookies):
                self._sync_from_httpx_cookies(self._http.cookies)
            return self._handle_whitelist_response(resp, code)
        with httpx.Client(
            cookies=self._build_httpx_cookies(),
            follow_redirects=True,
            timeout=self.timeout,
            proxy=self.proxy,
        ) as client:
            resp = client.post(url, params={"code": code}, headers=headers)
            self._sync_from_httpx_cookies(client.cookies)
            return self._handle_whitelist_response(resp, code)

    async def async_whitelist_ip(self, code_or_url: str) -> dict[str, Any]:
        """Async version of whitelist_ip."""
        code = self._extract_whitelist_code(code_or_url)
        url = f"{self.base_url}/v1/api/loginwhitelist/whitelist"
        headers = {
            k: v
            for k, v in self._get_headers(target_url=url).items()
            if k not in ("Authorization", "Cookie")
        }
        if self._async_http is not None:
            if isinstance(getattr(self._async_http, "cookies", None), httpx.Cookies):
                self._populate_httpx_cookies(self._async_http.cookies)
            resp = await self._async_http.post(
                url, params={"code": code}, headers=headers
            )
            if isinstance(getattr(self._async_http, "cookies", None), httpx.Cookies):
                self._sync_from_httpx_cookies(self._async_http.cookies)
            return await self._async_handle_whitelist_response(resp, code)
        async with httpx.AsyncClient(
            cookies=self._build_httpx_cookies(),
            follow_redirects=True,
            timeout=self.timeout,
            proxy=self.proxy,
        ) as client:
            resp = await client.post(url, params={"code": code}, headers=headers)
            self._sync_from_httpx_cookies(client.cookies)
            return await self._async_handle_whitelist_response(resp, code)

    def _get_headers(self, target_url: str | None = None) -> dict[str, str]:
        import sys

        if sys.platform == "darwin":
            ua = (
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"
            )
        else:
            ua = (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"
            )

        headers = {
            "accept": "application/json, text/plain, */*",
            "accept-language": "nl,en-GB;q=0.9,en;q=0.8",
            "content-type": "application/json",
            "dnt": "1",
            "origin": self.base_url,
            "user-agent": ua,
        }
        cookie_parts: list[str] = []
        emitted_names: set[str] = set()
        if self.auth_token:
            headers["Authorization"] = self.auth_token
            cookie_parts.append(f"auth-token={self.auth_token}")
            emitted_names.add("auth-token")

        resolved_url = target_url or self.base_url
        now_ts = time.time()
        matched_by_name: dict[str, tuple[int, str]] = {}
        for rec in self._cookie_records.values():
            cname = rec["name"]
            if cname == "auth-token":
                continue
            if _cookie_matches_url(rec, resolved_url, now_ts=now_ts):
                dom = str(rec.get("domain") or "")
                spec = 2 if (dom and not dom.startswith(".")) else (1 if dom else 0)
                prev = matched_by_name.get(cname)
                if prev is None or spec >= prev[0]:
                    matched_by_name[cname] = (spec, rec["value"])

        for cname, (_, cval) in matched_by_name.items():
            cookie_parts.append(f"{cname}={cval}")
            emitted_names.add(cname)

        for k, v in self.cookies.items():
            if k not in emitted_names and v:
                has_scoped_record = any(
                    rec["name"] == k for rec in self._cookie_records.values()
                )
                if not has_scoped_record:
                    cookie_parts.append(f"{k}={v}")
                    emitted_names.add(k)

        if cookie_parts:
            headers["Cookie"] = "; ".join(cookie_parts)

        return headers

    @staticmethod
    def _is_session_expired_response(response: httpx.Response) -> bool:
        """Return True if an HTTP response indicates an expired or unauthenticated session."""
        if response.status_code == 401:
            return True
        body = response.text
        if (
            "SECURITY_010" in body
            or "Niet ingelogd" in body
            or '"errorType":"security"' in body
        ):
            return True
        if response.status_code in (200, 201) and body.strip():
            try:
                data = response.json()
                if isinstance(data, dict) and data.get("errorType") == "security":
                    return True
            except Exception:  # nosec B110
                pass
        return False

    def _check_response(self, response: httpx.Response) -> Any:
        """Validate response status and detect session expiration or upstream error envelopes."""
        self._update_cookies_from_response(response)
        body = response.text
        if response.status_code == 401:
            raise SessionExpiredError(
                "e-Boekhouden web session expired or unauthorized"
            )

        if (
            "SECURITY_010" in body
            or "Niet ingelogd" in body
            or '"errorType":"security"' in body
        ):
            raise SessionExpiredError(
                "e-Boekhouden session expired (SECURITY_010 / Niet ingelogd)"
            )

        if response.status_code not in (200, 201, 204):
            raise WebSessionError(
                f"Web session API returned HTTP {response.status_code}: {body[:200]}"
            )

        if not body.strip():
            return {"success": True}

        try:
            data = response.json()
        except Exception as exc:
            raise WebSessionError(
                f"Failed to parse JSON response: {body[:200]}"
            ) from exc

        if isinstance(data, dict):
            error_type = data.get("errorType")
            if error_type:
                if error_type == "security":
                    raise SessionExpiredError(
                        f"Security error: {data.get('message', 'session invalid')}"
                    )
                msg = data.get("message") or data.get("code") or error_type
                raise WebSessionError(f"e-Boekhouden: {msg}")

        return data

    # ---------------- Sync Methods ---------------- #

    def _get_sync_client(self) -> httpx.Client | _SyncAutoAuthClient:
        if self._http is not None:
            return _SyncAutoAuthClient(self, self._http)
        raw_client = httpx.Client(
            base_url=self.base_url,
            headers=self._get_headers(),
            timeout=self.timeout,
            proxy=self.proxy,
        )
        return _SyncAutoAuthClient(self, raw_client)

    def _get_async_client(self) -> _AsyncAutoAuthClient:
        if self._async_http is not None:
            return _AsyncAutoAuthClient(self, self._async_http, close_on_exit=False)
        raw_client = httpx.AsyncClient(
            base_url=self.base_url,
            headers=self._get_headers(),
            timeout=self.timeout,
            proxy=self.proxy,
        )
        return _AsyncAutoAuthClient(self, raw_client, close_on_exit=True)

    def get_import_grid(self, offset: int = 0, limit: int = 50) -> dict[str, Any]:
        """Fetch unprocessed bank statement rows from /v1/api/import/gridtable.

        Returns:
            Dictionary with 'rowCount', 'rows' (parsed list of dicts), and 'raw'.
        """
        url = f"{self.base_url}/v1/api/import/gridtable?offset={offset}&limit={limit}&orderBy=&sortDirection=1"
        client = self._get_sync_client()
        try:
            resp = client.get(url, headers=self._get_headers())
            raw = self._check_response(resp)
            return {
                "rowCount": raw.get("rowCount", 0),
                "rows": parse_import_grid(raw),
                "raw": raw,
            }
        finally:
            if self._http is None:
                client.close()

    def get_mutatie_by_afschrift(self, params: dict[str, Any]) -> dict[str, Any]:
        """Fetch pre-fill suggestion for a bank statement line from /v1/api/mutatie/getmutatiebyafschrift."""
        query_str = urlencode({k: str(v) for k, v in params.items()})
        url = f"{self.base_url}/v1/api/mutatie/getmutatiebyafschrift?{query_str}"
        client = self._get_sync_client()
        try:
            resp = client.get(url, headers=self._get_headers())
            return self._check_response(resp)
        finally:
            if self._http is None:
                client.close()

    def link_file_to_mutation(self, mutation_id: int, file_id: int) -> dict[str, Any]:
        """Attach archive file to a mutation via POST /v1/api/folderkoppel/koppel/item."""
        url = f"{self.base_url}/v1/api/folderkoppel/koppel/item"
        payload = {
            "koppelId": mutation_id,
            "folders": [{"id": file_id, "soort": "F"}],
            "koppelType": "MUT",
        }
        client = self._get_sync_client()
        try:
            resp = client.post(url, json=payload, headers=self._get_headers())
            return self._check_response(resp)
        finally:
            if self._http is None:
                client.close()

    def get_archive_folders(self) -> Any:
        """Fetch Digital Archive folders via GET /v1/api/folder/directory."""
        url = f"{self.base_url}/v1/api/folder/directory"
        client = self._get_sync_client()
        try:
            resp = client.get(url, headers=self._get_headers())
            return self._check_response(resp)
        finally:
            if self._http is None:
                client.close()

    def get_archive_files(self, folder_id: int, include_deleted: bool = False) -> Any:
        """Fetch files and subfolders in a Digital Archive folder via GET /v1/api/folder/{folder_id}/filelist."""
        inc_del = str(include_deleted).lower()
        url = f"{self.base_url}/v1/api/folder/{folder_id}/filelist?includeDelete={inc_del}"
        client = self._get_sync_client()
        try:
            resp = client.get(url, headers=self._get_headers())
            return self._check_response(resp)
        finally:
            if self._http is None:
                client.close()

    def get_recognized_invoice_model(self, file_id: int) -> Any:
        """Fetch internal AI OCR recognition model for a Digital Archive file via GET /v1/api/mutatie/folder/{file_id}/model."""
        url = f"{self.base_url}/v1/api/mutatie/folder/{file_id}/model"
        client = self._get_sync_client()
        try:
            resp = client.get(url, headers=self._get_headers())
            return self._check_response(resp)
        finally:
            if self._http is None:
                client.close()

    def get_mutation_model_by_number(self, mutation_number: int) -> Any:
        """Fetch full web mutation model for an existing mutation number via GET /v1/api/mutatie/nr/{mutation_number}/model."""
        url = f"{self.base_url}/v1/api/mutatie/nr/{mutation_number}/model"
        client = self._get_sync_client()
        try:
            resp = client.get(url, headers=self._get_headers())
            return self._check_response(resp)
        finally:
            if self._http is None:
                client.close()

    def save_web_mutation(self, payload: dict[str, Any]) -> Any:
        """Create (POST) or update (PUT) a mutation in the web UI format via /v1/api/mutatie."""
        url = f"{self.base_url}/v1/api/mutatie"
        is_update = bool(payload.get("mutatie", {}).get("nr"))
        normalized = normalize_web_mutation_payload(payload, is_update=is_update)
        client = self._get_sync_client()
        try:
            if is_update:
                resp = client.put(url, json=normalized, headers=self._get_headers())
            else:
                resp = client.post(url, json=normalized, headers=self._get_headers())
            return self._check_response(resp)
        finally:
            if self._http is None:
                client.close()

    def move_archive_files(self, file_ids: list[int], target_folder_id: int) -> Any:
        """Move files in the Digital Archive via POST /v1/api/folder/bulk/update/{target_folder_id}."""
        url = f"{self.base_url}/v1/api/folder/bulk/update/{target_folder_id}"
        client = self._get_sync_client()
        try:
            resp = client.post(url, json=file_ids, headers=self._get_headers())
            return self._check_response(resp)
        finally:
            if self._http is None:
                client.close()

    def create_archive_folder(self, name: str, parent_folder_id: int = 0) -> Any:
        """Create a Digital Archive folder via POST /v1/api/folder/directory."""
        url = f"{self.base_url}/v1/api/folder/directory"
        payload = {"parentFolderId": parent_folder_id, "name": name}
        client = self._get_sync_client()
        try:
            resp = client.post(url, json=payload, headers=self._get_headers())
            return self._check_response(resp)
        finally:
            if self._http is None:
                client.close()

    def upload_archive_file(
        self,
        file_path: str | Path,
        folder_id: int = 0,
        file_name: str | None = None,
        overwrite: bool = True,
    ) -> Any:
        """Upload a local file to a Digital Archive folder via POST /v1/api/folder/upload."""
        path = _validate_local_file_path(file_path)
        resolved_name = file_name or path.name
        b64_data = base64.b64encode(path.read_bytes()).decode("ascii")
        url = f"{self.base_url}/v1/api/folder/upload"
        payload = {
            "fileName": resolved_name,
            "data": b64_data,
            "overwrite": overwrite,
            "folderId": folder_id,
        }
        client = self._get_sync_client()
        try:
            resp = client.post(url, json=payload, headers=self._get_headers())
            return self._check_response(resp)
        finally:
            if self._http is None:
                client.close()

    def delete_web_mutations(self, mutation_numbers: list[int]) -> dict[str, Any]:
        """Resolve mutation numbers (nr) to internal grid IDs and delete via POST /v1/api/mutatie/bulk/delete."""
        grid_url = f"{self.base_url}/v1/api/mutatie/gridtable"
        del_url = f"{self.base_url}/v1/api/mutatie/bulk/delete"
        client = self._get_sync_client()
        try:
            internal_ids: list[int] = []
            resolved_map: dict[int, int] = {}
            for nr in mutation_numbers:
                resp = client.post(
                    grid_url,
                    json={"filter": {"nr": str(nr)}},
                    headers=self._get_headers(),
                )
                grid_data = self._check_response(resp)
                rows = grid_data.get("data", []) if isinstance(grid_data, dict) else []
                for row in rows:
                    if (
                        isinstance(row, list)
                        and len(row) >= 2
                        and str(row[1]) == str(nr)
                    ):
                        internal_ids.append(int(row[0]))
                        resolved_map[int(nr)] = int(row[0])
                        break
            if not internal_ids:
                raise WebSessionError(
                    f"No matching internal mutation IDs found for mutation_numbers={mutation_numbers}"
                )
            del_resp = client.post(
                del_url, json=internal_ids, headers=self._get_headers()
            )
            del_result = self._check_response(del_resp)
            return {
                "mutation_numbers": mutation_numbers,
                "resolved_ids": resolved_map,
                "response": del_result,
            }
        finally:
            if self._http is None:
                client.close()

    def get_time_projects(self, active_only: bool = False) -> list[dict[str, Any]]:
        """Fetch time-tracking projects via /v1/api/project/getall and /v1/api/project/gridtable."""
        active_flag = "true" if active_only else "false"
        getall_url = f"{self.base_url}/v1/api/project/getall/{active_flag}"
        grid_url = f"{self.base_url}/v1/api/project/gridtable?offset=0&limit=50&orderBy=&sortDirection=1"
        client = self._get_sync_client()
        try:
            resp_all = client.get(getall_url, headers=self._get_headers())
            raw_all = self._check_response(resp_all)
            projects = raw_all if isinstance(raw_all, list) else []

            resp_grid = client.get(grid_url, headers=self._get_headers())
            raw_grid = self._check_response(resp_grid)
            grid_rows = parse_gridtable_rows(raw_grid)
            rel_by_id = {
                int(r["id"]): r.get("relatie")
                for r in grid_rows
                if r.get("id") is not None
            }

            result: list[dict[str, Any]] = []
            for p in projects:
                if not isinstance(p, dict):
                    continue
                pid = int(p.get("id") or 0)
                item = dict(p)
                if pid in rel_by_id:
                    item["relatie"] = rel_by_id[pid]
                result.append(item)
            return result
        finally:
            if self._http is None:
                client.close()

    def get_time_activities(self, active_only: bool = False) -> list[dict[str, Any]]:
        """Fetch time-tracking activities and rates via /v1/api/activiteit/getall."""
        active_flag = "true" if active_only else "false"
        url = f"{self.base_url}/v1/api/activiteit/getall/{active_flag}"
        client = self._get_sync_client()
        try:
            resp = client.get(url, headers=self._get_headers())
            raw = self._check_response(resp)
            return raw if isinstance(raw, list) else []
        finally:
            if self._http is None:
                client.close()

    def _build_time_entries_query(
        self,
        *,
        offset: int,
        limit: int,
        status: str,
        project_id: int | None,
        activity_id: int | None,
        period_start: str | None,
        period_end: str | None,
        include_non_billable: bool,
        include_notes: bool,
    ) -> str:
        status_norm = (status or "uninvoiced").strip().lower()
        if status_norm in ("uninvoiced", "factureren", "wip", "open"):
            zoeken_in = "FACTUREREN"
        elif status_norm in ("invoiced", "gefactureerd", "billed"):
            zoeken_in = "GEFACTUREERD"
        else:
            zoeken_in = "0"

        params: dict[str, str] = {
            "offset": str(offset),
            "limit": str(min(limit, 50)),
            "orderBy": "",
            "sortDirection": "1",
            "zoekenIn": zoeken_in,
            "showOpmerkingen": "true" if include_notes else "false",
        }
        if include_non_billable:
            params["nietFacturabel"] = "true"
        if project_id:
            params["projectId"] = str(project_id)
        if activity_id:
            params["activiteitId"] = str(activity_id)
        if period_start:
            params["periodStart"] = str(period_start)
        if period_end:
            params["periodEnd"] = str(period_end)
        return f"{self.base_url}/v1/api/uur/factureren/gridtable?{urlencode(params)}"

    def get_time_entries(
        self,
        *,
        status: str = "uninvoiced",
        project_id: int | None = None,
        activity_id: int | None = None,
        period_start: str | None = None,
        period_end: str | None = None,
        include_non_billable: bool = False,
        include_notes: bool = True,
        max_rows: int = 500,
    ) -> dict[str, Any]:
        """Fetch time entries from /v1/api/uur/factureren/gridtable with automatic 50-row pagination."""
        client = self._get_sync_client()
        try:
            all_rows: list[dict[str, Any]] = []
            offset = 0
            total_row_count = 0
            while len(all_rows) < max_rows:
                page_limit = min(50, max_rows - len(all_rows))
                url = self._build_time_entries_query(
                    offset=offset,
                    limit=page_limit,
                    status=status,
                    project_id=project_id,
                    activity_id=activity_id,
                    period_start=period_start,
                    period_end=period_end,
                    include_non_billable=include_non_billable,
                    include_notes=include_notes,
                )
                resp = client.get(url, headers=self._get_headers())
                raw = self._check_response(resp)
                total_row_count = int(raw.get("rowCount", 0))
                page_rows = parse_gridtable_rows(raw)
                if not page_rows:
                    break
                all_rows.extend(page_rows)
                offset += len(page_rows)
                if offset >= total_row_count or len(page_rows) < 50:
                    break

            projects = self.get_time_projects(active_only=False)
            activities = self.get_time_activities(active_only=False)
            proj_map = {int(p["id"]): p for p in projects if p.get("id") is not None}
            act_map = {str(a["naam"]): a for a in activities if a.get("naam")}

            summary = summarize_time_entries(all_rows, proj_map, act_map)
            return {
                "status_filter": status,
                "rowCount": total_row_count,
                "fetchedCount": len(all_rows),
                "summary": summary,
                "rows": all_rows,
            }
        finally:
            if self._http is None:
                client.close()

    def get_time_project(self, project_id: int) -> dict[str, Any]:
        """Fetch a single time-tracking project via GET /v1/api/project/{project_id}."""
        client = self._get_sync_client()
        try:
            url = f"{self.base_url}/v1/api/project/{int(project_id)}"
            resp = client.get(url, headers=self._get_headers())
            return self._check_response(resp)
        finally:
            if self._http is None:
                client.close()

    def create_time_project(
        self,
        *,
        name: str,
        relation_id: int | None = None,
        active: bool = True,
        invoice_template_id: int | None = None,
        invoicing_method: int = 1,
        group_by: int = 0,
        description_type: int = 1,
        hourly_rate: float = 0.0,
        hourly_rate_in_ex: str = "EX",
        hourly_rate_ledger_id: int | None = None,
        hourly_rate_vat_code: str | None = None,
        km_rate: float = 0.0,
        km_rate_in_ex: str = "EX",
        km_rate_ledger_id: int | None = None,
        km_rate_vat_code: str | None = None,
        cost_center_id: int = 0,
        notes: str = "",
        limit_enabled: bool = False,
        limit_hours: float = 0.0,
        limit_type: int = 0,
        alert_percentage: int = 0,
        alert_user_ids: list[int] | None = None,
    ) -> dict[str, Any]:
        """Create a time project via POST /v1/api/project."""
        client = self._get_sync_client()
        try:
            hdrs = self._get_headers()
            need_ledgers = (
                hourly_rate_ledger_id is not None and hourly_rate_ledger_id < 1_000_000
            ) or (km_rate_ledger_id is not None and km_rate_ledger_id < 1_000_000)
            ledgers: list[dict[str, Any]] = []
            if need_ledgers:
                gbr_resp = self._check_response(
                    client.get(
                        f"{self.base_url}/v1/api/grootboekrekening/selectlist/actief/VWBAL",
                        headers=hdrs,
                    )
                )
                if isinstance(gbr_resp, list):
                    ledgers = gbr_resp

            resolved_hr_ledger = hourly_rate_ledger_id
            if resolved_hr_ledger is not None and resolved_hr_ledger < 1_000_000:
                resolved_hr_ledger = resolve_revenue_ledger_id(
                    ledgers,
                    ledger_id=hourly_rate_ledger_id,
                    vat_code=hourly_rate_vat_code or "BI_EU_VERK_D",
                )

            resolved_km_ledger = km_rate_ledger_id
            if resolved_km_ledger is not None and resolved_km_ledger < 1_000_000:
                resolved_km_ledger = resolve_revenue_ledger_id(
                    ledgers,
                    ledger_id=km_rate_ledger_id,
                    vat_code=km_rate_vat_code or "BI_EU_VERK_D",
                )

            payload: dict[str, Any] = {
                "id": 0,
                "naam": str(name),
                "actief": bool(active),
                "relatieId": int(relation_id) if relation_id is not None else 0,
                "factuurSjabloonId": (
                    int(invoice_template_id) if invoice_template_id is not None else 0
                ),
                "factuurWijze": int(invoicing_method),
                "factuurGroeperenOp": int(group_by),
                "factuurOmschrijvingType": int(description_type),
                "uurtarief": float(hourly_rate),
                "uurtariefInEx": (
                    "IN" if str(hourly_rate_in_ex).upper() == "IN" else "EX"
                ),
                "uurtariefGrootboekrekeningId": (
                    int(resolved_hr_ledger) if resolved_hr_ledger else 0
                ),
                "uurtariefBtwCode": str(hourly_rate_vat_code or ""),
                "kmtarief": float(km_rate),
                "kmtariefInEx": "IN" if str(km_rate_in_ex).upper() == "IN" else "EX",
                "kmtariefGrootboekrekeningId": (
                    int(resolved_km_ledger) if resolved_km_ledger else 0
                ),
                "kmtariefBtwCode": str(km_rate_vat_code or ""),
                "kostenplaatsId": int(cost_center_id or 0),
                "notities": str(notes or ""),
                "stelLimietIn": bool(limit_enabled),
                "limiet": float(limit_hours),
                "limietType": int(limit_type),
                "stuurMeldingBijPercentage": int(alert_percentage),
                "stuurMeldingGebruikerIds": alert_user_ids or [],
            }
            url = f"{self.base_url}/v1/api/project"
            resp = client.post(url, json=payload, headers=hdrs)
            result = self._check_response(resp)
            return (
                result
                if isinstance(result, dict)
                else {"id": result, "project": payload}
            )
        finally:
            if self._http is None:
                client.close()

    def update_time_project(
        self,
        project_id: int,
        *,
        name: str | None = None,
        active: bool | None = None,
        relation_id: int | None = None,
        invoice_template_id: int | None = None,
        invoicing_method: int | None = None,
        group_by: int | None = None,
        description_type: int | None = None,
        hourly_rate: float | None = None,
        hourly_rate_in_ex: str | None = None,
        hourly_rate_ledger_id: int | None = None,
        hourly_rate_vat_code: str | None = None,
        km_rate: float | None = None,
        km_rate_in_ex: str | None = None,
        km_rate_ledger_id: int | None = None,
        km_rate_vat_code: str | None = None,
        cost_center_id: int | None = None,
        notes: str | None = None,
        limit_enabled: bool | None = None,
        limit_hours: float | None = None,
        limit_type: int | None = None,
        alert_percentage: int | None = None,
        alert_user_ids: list[int] | None = None,
    ) -> dict[str, Any]:
        """Update a time project via PUT /v1/api/project."""
        client = self._get_sync_client()
        try:
            hdrs = self._get_headers()
            current = self.get_time_project(project_id)
            payload = dict(current)

            need_ledgers = (
                hourly_rate_ledger_id is not None and hourly_rate_ledger_id < 1_000_000
            ) or (km_rate_ledger_id is not None and km_rate_ledger_id < 1_000_000)
            ledgers: list[dict[str, Any]] = []
            if need_ledgers:
                gbr_resp = self._check_response(
                    client.get(
                        f"{self.base_url}/v1/api/grootboekrekening/selectlist/actief/VWBAL",
                        headers=hdrs,
                    )
                )
                if isinstance(gbr_resp, list):
                    ledgers = gbr_resp

            if name is not None:
                payload["naam"] = str(name)
            if active is not None:
                payload["actief"] = bool(active)
            if relation_id is not None:
                payload["relatieId"] = int(relation_id)
            if invoice_template_id is not None:
                payload["factuurSjabloonId"] = int(invoice_template_id)
            if invoicing_method is not None:
                payload["factuurWijze"] = int(invoicing_method)
            if group_by is not None:
                payload["factuurGroeperenOp"] = int(group_by)
            if description_type is not None:
                payload["factuurOmschrijvingType"] = int(description_type)
            if hourly_rate is not None:
                payload["uurtarief"] = float(hourly_rate)
            if hourly_rate_in_ex is not None:
                payload["uurtariefInEx"] = (
                    "IN" if str(hourly_rate_in_ex).upper() == "IN" else "EX"
                )
            if hourly_rate_ledger_id is not None:
                hr_lid = hourly_rate_ledger_id
                if hr_lid < 1_000_000:
                    hr_lid = resolve_revenue_ledger_id(
                        ledgers,
                        ledger_id=hr_lid,
                        vat_code=hourly_rate_vat_code
                        or payload.get("uurtariefBtwCode")
                        or "BI_EU_VERK_D",
                    )
                payload["uurtariefGrootboekrekeningId"] = int(hr_lid)
            if hourly_rate_vat_code is not None:
                payload["uurtariefBtwCode"] = str(hourly_rate_vat_code)
            if km_rate is not None:
                payload["kmtarief"] = float(km_rate)
            if km_rate_in_ex is not None:
                payload["kmtariefInEx"] = (
                    "IN" if str(km_rate_in_ex).upper() == "IN" else "EX"
                )
            if km_rate_ledger_id is not None:
                km_lid = km_rate_ledger_id
                if km_lid < 1_000_000:
                    km_lid = resolve_revenue_ledger_id(
                        ledgers,
                        ledger_id=km_lid,
                        vat_code=km_rate_vat_code
                        or payload.get("kmtariefBtwCode")
                        or "BI_EU_VERK_D",
                    )
                payload["kmtariefGrootboekrekeningId"] = int(km_lid)
            if km_rate_vat_code is not None:
                payload["kmtariefBtwCode"] = str(km_rate_vat_code)
            if cost_center_id is not None:
                payload["kostenplaatsId"] = int(cost_center_id)
            if notes is not None:
                payload["notities"] = str(notes)
            if limit_enabled is not None:
                payload["stelLimietIn"] = bool(limit_enabled)
            if limit_hours is not None:
                payload["limiet"] = float(limit_hours)
            if limit_type is not None:
                payload["limietType"] = int(limit_type)
            if alert_percentage is not None:
                payload["stuurMeldingBijPercentage"] = int(alert_percentage)
            if alert_user_ids is not None:
                payload["stuurMeldingGebruikerIds"] = alert_user_ids

            url = f"{self.base_url}/v1/api/project"
            resp = client.put(url, json=payload, headers=hdrs)
            result = self._check_response(resp)
            return (
                result
                if isinstance(result, dict)
                else {"id": int(project_id), "project": payload}
            )
        finally:
            if self._http is None:
                client.close()

    def get_time_entry(self, entry_id: int) -> dict[str, Any]:
        """Fetch a single time entry via GET /v1/api/uur/{entry_id}."""
        client = self._get_sync_client()
        try:
            url = f"{self.base_url}/v1/api/uur/{int(entry_id)}"
            resp = client.get(url, headers=self._get_headers())
            return self._check_response(resp)
        finally:
            if self._http is None:
                client.close()

    def create_time_entry(
        self,
        *,
        project_id: int,
        activity_id: int,
        hours: float,
        date: str | dict[str, int] | None = None,
        employee_id: int | None = None,
        notes: str = "",
        billable: bool = True,
        kilometers: float = 0.0,
    ) -> dict[str, Any]:
        """Create a time entry via POST /v1/api/uur."""
        client = self._get_sync_client()
        try:
            hdrs = self._get_headers()
            resolved_emp_id = employee_id
            if resolved_emp_id is None:
                try:
                    users_resp = self._check_response(
                        client.get(
                            f"{self.base_url}/v1/api/user/selectlist", headers=hdrs
                        )
                    )
                    if (
                        isinstance(users_resp, list)
                        and users_resp
                        and users_resp[0].get("id")
                    ):
                        resolved_emp_id = int(users_resp[0]["id"])
                except Exception:
                    resolved_emp_id = 0

            datum_dict = parse_eb_date_dict(date, default_offset_days=0)
            payload: dict[str, Any] = {
                "id": 0,
                "datum": datum_dict,
                "gebruikerId": int(resolved_emp_id or 0),
                "projectId": int(project_id),
                "activiteitId": int(activity_id),
                "aantalUren": float(hours),
                "opmerkingen": str(notes or ""),
                "aantalKilometers": float(kilometers or 0.0),
            }
            url = f"{self.base_url}/v1/api/uur"
            resp = client.post(url, json=payload, headers=hdrs)
            result = self._check_response(resp)
            return (
                result if isinstance(result, dict) else {"id": result, "entry": payload}
            )
        finally:
            if self._http is None:
                client.close()

    def update_time_entry(
        self,
        entry_id: int,
        *,
        date: str | dict[str, int] | None = None,
        hours: float | None = None,
        project_id: int | None = None,
        activity_id: int | None = None,
        employee_id: int | None = None,
        notes: str | None = None,
        billable: bool | None = None,
        kilometers: float | None = None,
    ) -> dict[str, Any]:
        """Update an existing time entry via PUT /v1/api/uur."""
        client = self._get_sync_client()
        try:
            current = self.get_time_entry(entry_id)
            payload = dict(current)
            if date is not None:
                payload["datum"] = parse_eb_date_dict(date)
            if hours is not None:
                payload["aantalUren"] = float(hours)
                payload.pop("aantal", None)
            if project_id is not None:
                payload["projectId"] = int(project_id)
            if activity_id is not None:
                payload["activiteitId"] = int(activity_id)
            if employee_id is not None:
                payload["gebruikerId"] = int(employee_id)
                payload.pop("medewerkerId", None)
            if notes is not None:
                payload["opmerkingen"] = str(notes)
            if kilometers is not None:
                payload["aantalKilometers"] = float(kilometers)
                payload.pop("kilometers", None)

            url = f"{self.base_url}/v1/api/uur"
            resp = client.put(url, json=payload, headers=self._get_headers())
            result = self._check_response(resp)
            return (
                result
                if isinstance(result, dict)
                else {"id": int(entry_id), "entry": payload}
            )
        finally:
            if self._http is None:
                client.close()

    def delete_time_entry(self, entry_id: int) -> dict[str, Any]:
        """Delete a time entry via DELETE /v1/api/uur/{entry_id}."""
        client = self._get_sync_client()
        try:
            url = f"{self.base_url}/v1/api/uur/{int(entry_id)}"
            resp = client.delete(url, headers=self._get_headers())
            res = self._check_response(resp)
            return {"success": True, "entry_id": int(entry_id), "response": res}
        finally:
            if self._http is None:
                client.close()

    def invoice_time_entries(
        self,
        entry_ids: list[int],
        *,
        date: str | None = None,
        group_by: int = 4,
        description_type: int = 2,
        process_directly: bool = True,
        send_directly: bool = False,
        reference: str | None = None,
        invoice_text: str | None = None,
    ) -> dict[str, Any]:
        """Convert time entries into an invoice via POST /v1/api/uur/factureren."""
        if date:
            date_str = format_eb_date_dict(parse_eb_date_dict(date)) or str(date)[:10]
        else:
            date_str = dt.date.today().isoformat()

        payload: dict[str, Any] = {
            "ids": [int(eid) for eid in entry_ids],
            "groeperenOp": int(group_by),
            "datum": date_str,
            "omschrijvingType": int(description_type),
            "verwerkDirect": bool(process_directly),
            "verstuurDirect": bool(send_directly),
        }
        url = f"{self.base_url}/v1/api/uur/factureren"
        client = self._get_sync_client()
        try:
            resp = client.post(url, json=payload, headers=self._get_headers())
            result = self._check_response(resp)
            if isinstance(result, dict):
                error_count = result.get("errorCount", 0)
                error_messages = result.get("errorMessages") or []
                if error_count > 0 or error_messages:
                    raise WebSessionError(
                        f"Failed to invoice time entries: {', '.join(str(m) for m in error_messages) or 'errorCount > 0'}"
                    )

            created_ids: list[int] = []
            if isinstance(result, dict) and isinstance(result.get("ids"), list):
                created_ids = [int(i) for i in result["ids"]]

            updated_invoices: list[dict[str, Any]] = []
            if (reference is not None or invoice_text is not None) and created_ids:
                for inv_id in created_ids:
                    upd = self.update_invoice(
                        invoice_id=inv_id,
                        reference=reference,
                        invoice_text=invoice_text,
                    )
                    updated_invoices.append(upd)

            return {
                "success": True,
                "invoice_ids": created_ids,
                "reference": reference,
                "invoice_text": invoice_text,
                "response": result,
                "updated_invoices": updated_invoices,
            }
        finally:
            if self._http is None:
                client.close()

    @staticmethod
    def _extract_factuur_header(raw_data: Any) -> dict[str, Any]:
        """Extract mutable factuur header dict from GET /v1/api/factuur/{id} response."""
        return (
            dict(raw_data["factuur"])
            if isinstance(raw_data, dict) and "factuur" in raw_data
            else dict(raw_data)
        )

    @staticmethod
    def _apply_invoice_header_updates(
        factuur_obj: dict[str, Any],
        *,
        reference: str | None = None,
        invoice_text: str | None = None,
        date: str | None = None,
        payment_term_days: int | None = None,
        template_id: int | None = None,
        internal_note: str | None = None,
        in_ex_vat: str | None = None,
    ) -> dict[str, Any]:
        """Apply optional header-field mutations to a factuur dict."""
        if reference is not None:
            factuur_obj["kenmerk"] = str(reference)
        if invoice_text is not None:
            factuur_obj["factuurtekst"] = str(invoice_text)
        if date is not None:
            factuur_obj["datum"] = parse_eb_date_dict(date)
        if payment_term_days is not None:
            term_val = int(payment_term_days)
            factuur_obj["betalingstermijn"] = term_val
            if "termijn" in factuur_obj:
                factuur_obj["termijn"] = term_val
        if template_id is not None:
            factuur_obj["sjabloonId"] = int(template_id)
        if internal_note is not None:
            factuur_obj["notitie"] = str(internal_note)
        if in_ex_vat is not None:
            factuur_obj["inEx"] = "IN" if str(in_ex_vat).upper() == "IN" else "EX"
        return factuur_obj

    @staticmethod
    def _has_invoice_item_operations(
        *,
        items: list[dict[str, Any]] | None = None,
        add_items: list[dict[str, Any]] | None = None,
        update_items: list[dict[str, Any]] | None = None,
        delete_item_ids: list[int] | None = None,
        delete_item_codes: list[str] | None = None,
        delete_item_indices: list[int] | None = None,
    ) -> bool:
        """Return True if any line-item edit arguments were supplied."""
        return any(
            x is not None
            for x in (
                items,
                add_items,
                update_items,
                delete_item_ids,
                delete_item_codes,
                delete_item_indices,
            )
        )

    @staticmethod
    def _needs_invoice_ledger_lookup(
        *,
        items: list[dict[str, Any]] | None = None,
        add_items: list[dict[str, Any]] | None = None,
        update_items: list[dict[str, Any]] | None = None,
    ) -> bool:
        """Return True if any inserted or updated invoice item requires ledger resolution."""
        for it in list(items or []) + list(add_items or []):
            raw_lid = it.get("ledger_id") or it.get("grootboekId")
            if raw_lid is None or int(raw_lid) < 1_000_000:
                return True
        for patch in update_items or []:
            raw_lid = patch.get("ledger_id")
            if raw_lid is not None and int(raw_lid) < 1_000_000:
                return True
        return False

    @staticmethod
    def _finalize_invoice_update_payload(
        factuur_obj: dict[str, Any],
        existing_raw_items: list[dict[str, Any]],
        *,
        invoice_id: int,
        ledgers: list[dict[str, Any]] | None,
        items: list[dict[str, Any]] | None = None,
        replace_items: bool = True,
        add_items: list[dict[str, Any]] | None = None,
        update_items: list[dict[str, Any]] | None = None,
        delete_item_ids: list[int] | None = None,
        delete_item_codes: list[str] | None = None,
        delete_item_indices: list[int] | None = None,
    ) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, float]]:
        """Build PUT /v1/api/factuur/model payload with diffed items and recalculated VAT/totals."""
        norm_in_ex = (
            "IN" if str(factuur_obj.get("inEx") or "EX").upper() == "IN" else "EX"
        )
        admin_id_raw = factuur_obj.get("administratieId")
        admin_id = int(admin_id_raw) if admin_id_raw is not None else None
        factuur_items_diff, final_items = plan_invoice_items_diff(
            existing_raw_items,
            invoice_id=int(invoice_id),
            administratie_id=admin_id,
            in_ex_vat=norm_in_ex,
            ledgers=ledgers,
            items=items,
            replace_items=replace_items,
            add_items=add_items,
            update_items=update_items,
            delete_item_ids=delete_item_ids,
            delete_item_codes=delete_item_codes,
            delete_item_indices=delete_item_indices,
        )
        # Enforce strict API invariant: delete MUST always be list[int]
        factuur_items_diff["delete"] = [int(x) for x in factuur_items_diff["delete"]]
        totals = recalculate_invoice_totals(final_items, in_ex_vat=norm_in_ex)
        factuur_obj.update(totals)
        return (
            {
                "factuur": factuur_obj,
                "factuurItems": factuur_items_diff,
            },
            final_items,
            totals,
        )

    @staticmethod
    def _build_invoice_update_response(
        *,
        invoice_id: int,
        factuur_obj: dict[str, Any],
        model_res: Any,
        has_item_ops: bool,
        factuur_items_diff: dict[str, list[Any]] | None = None,
        final_items: list[dict[str, Any]] | None = None,
        totals: dict[str, float] | None = None,
    ) -> dict[str, Any]:
        """Construct uniform response dictionary for sync and async update_invoice."""
        result: dict[str, Any] = {
            "success": True,
            "invoice_id": int(invoice_id),
            "reference": factuur_obj.get("kenmerk"),
            "invoice_text": factuur_obj.get("factuurtekst"),
            "response": model_res,
        }
        if has_item_ops and factuur_items_diff is not None and final_items is not None:
            result["totals"] = totals or {}
            result["item_changes"] = {
                "inserted_count": len(factuur_items_diff["insert"]),
                "updated_count": len(factuur_items_diff["update"]),
                "deleted_item_ids": list(factuur_items_diff["delete"]),
                "final_item_count": len(final_items),
            }
            result["items"] = final_items
        return result

    def get_invoice_items(self, invoice_id: int) -> list[dict[str, Any]]:
        """Fetch raw FactuurItem line items via GET /v1/api/factuuritem/griditems?factid={invoice_id}."""
        client = self._get_sync_client()
        try:
            url = (
                f"{self.base_url}/v1/api/factuuritem/griditems?factid={int(invoice_id)}"
            )
            resp = client.get(url, headers=self._get_headers())
            raw = self._check_response(resp)
            return _sort_invoice_items(raw) if isinstance(raw, list) else []
        finally:
            if self._http is None:
                client.close()

    def get_invoice_model(self, invoice_id: int) -> dict[str, Any]:
        """Fetch invoice header and raw FactuurItem line items with internal IDs."""
        client = self._get_sync_client()
        try:
            hdrs = self._get_headers()
            header_raw = self._check_response(
                client.get(
                    f"{self.base_url}/v1/api/factuur/{int(invoice_id)}", headers=hdrs
                )
            )
            items_raw = self._check_response(
                client.get(
                    f"{self.base_url}/v1/api/factuuritem/griditems?factid={int(invoice_id)}",
                    headers=hdrs,
                )
            )
            factuur_obj = self._extract_factuur_header(header_raw)
            items = (
                _sort_invoice_items(items_raw) if isinstance(items_raw, list) else []
            )
            return {
                "invoice_id": int(invoice_id),
                "factuur": factuur_obj,
                "items": items,
            }
        finally:
            if self._http is None:
                client.close()

    def update_invoice(
        self,
        invoice_id: int,
        *,
        reference: str | None = None,
        invoice_text: str | None = None,
        date: str | None = None,
        payment_term_days: int | None = None,
        template_id: int | None = None,
        internal_note: str | None = None,
        in_ex_vat: str | None = None,
        items: list[dict[str, Any]] | None = None,
        replace_items: bool = True,
        add_items: list[dict[str, Any]] | None = None,
        update_items: list[dict[str, Any]] | None = None,
        delete_item_ids: list[int] | None = None,
        delete_item_codes: list[str] | None = None,
        delete_item_indices: list[int] | None = None,
    ) -> dict[str, Any]:
        """Update invoice headers and/or line items via PUT /v1/api/factuur/model and regenerate PDF."""
        has_item_ops = self._has_invoice_item_operations(
            items=items,
            add_items=add_items,
            update_items=update_items,
            delete_item_ids=delete_item_ids,
            delete_item_codes=delete_item_codes,
            delete_item_indices=delete_item_indices,
        )
        client = self._get_sync_client()
        try:
            hdrs = self._get_headers()
            get_url = f"{self.base_url}/v1/api/factuur/{int(invoice_id)}"
            resp = client.get(get_url, headers=hdrs)
            raw_data = self._check_response(resp)

            factuur_obj = self._apply_invoice_header_updates(
                self._extract_factuur_header(raw_data),
                reference=reference,
                invoice_text=invoice_text,
                date=date,
                payment_term_days=payment_term_days,
                template_id=template_id,
                internal_note=internal_note,
                in_ex_vat=in_ex_vat,
            )

            factuur_items_diff: dict[str, list[Any]] | None = None
            final_items: list[dict[str, Any]] | None = None
            totals: dict[str, float] | None = None

            if has_item_ops:
                grid_url = f"{self.base_url}/v1/api/factuuritem/griditems?factid={int(invoice_id)}"
                grid_raw = self._check_response(client.get(grid_url, headers=hdrs))
                existing_raw_items = grid_raw if isinstance(grid_raw, list) else []

                ledgers: list[dict[str, Any]] = []
                if self._needs_invoice_ledger_lookup(
                    items=items, add_items=add_items, update_items=update_items
                ):
                    try:
                        gbr_resp = self._check_response(
                            client.get(
                                f"{self.base_url}/v1/api/grootboekrekening/selectlist/actief/VWBAL",
                                headers=hdrs,
                            )
                        )
                        if isinstance(gbr_resp, list):
                            ledgers = gbr_resp
                    except WebSessionError:
                        if not any(
                            ex.get("grootboekId") is not None
                            for ex in existing_raw_items
                        ):
                            raise

                model_payload, final_items, totals = (
                    self._finalize_invoice_update_payload(
                        factuur_obj,
                        existing_raw_items,
                        invoice_id=int(invoice_id),
                        ledgers=ledgers,
                        items=items,
                        replace_items=replace_items,
                        add_items=add_items,
                        update_items=update_items,
                        delete_item_ids=delete_item_ids,
                        delete_item_codes=delete_item_codes,
                        delete_item_indices=delete_item_indices,
                    )
                )
                factuur_items_diff = model_payload["factuurItems"]
            else:
                model_payload = {
                    "factuur": factuur_obj,
                    "factuurItems": {"insert": [], "update": [], "delete": []},
                }

            put_url = f"{self.base_url}/v1/api/factuur/model"
            put_resp = client.put(put_url, json=model_payload, headers=hdrs)
            model_res = self._check_response(put_resp)

            # Schedule PDF regeneration
            sched_url = f"{self.base_url}/v1/api/factuur/pdfinvoiceschedule?factuurId={int(invoice_id)}"
            try:
                sched_resp = client.get(sched_url, headers=hdrs)
                self._check_response(sched_resp)
            except Exception as sched_err:
                logger.warning(
                    "Could not schedule PDF invoice regeneration: %s", sched_err
                )

            return self._build_invoice_update_response(
                invoice_id=int(invoice_id),
                factuur_obj=factuur_obj,
                model_res=model_res,
                has_item_ops=has_item_ops,
                factuur_items_diff=factuur_items_diff,
                final_items=final_items,
                totals=totals,
            )
        finally:
            if self._http is None:
                client.close()

    def _build_quotes_query(
        self,
        *,
        offset: int = 0,
        limit: int = 50,
        quote_number: str | None = None,
        relation_id: int | None = None,
        status_id: int | None = None,
        assigned_user_id: int | None = None,
        date_from: str | None = None,
        date_to: str | None = None,
        expiration_from: str | None = None,
        expiration_to: str | None = None,
    ) -> str:
        params: dict[str, str] = {
            "offset": str(offset),
            "limit": str(min(limit, 500)),
            "orderBy": "",
            "sortDirection": "1",
        }
        if quote_number:
            params["nummer"] = str(quote_number)
        if relation_id is not None:
            params["relatieId"] = str(relation_id)
        if status_id is not None:
            params["statusId"] = str(status_id)
        if assigned_user_id is not None:
            params["behandelGebruikerId"] = str(assigned_user_id)
        if date_from:
            params["datumVan"] = str(date_from)
        if date_to:
            params["datumTot"] = str(date_to)
        if expiration_from:
            params["vervaldatumVan"] = str(expiration_from)
        if expiration_to:
            params["vervaldatumTot"] = str(expiration_to)
        return f"{self.base_url}/v1/api/offerte/gridtable?{urlencode(params)}"

    def get_quote_metadata(self) -> dict[str, Any]:
        """Fetch quote statuses, templates, users, and next quote number."""
        client = self._get_sync_client()
        try:
            hdrs = self._get_headers()
            statuses = self._check_response(
                client.get(f"{self.base_url}/v1/api/offertestatus", headers=hdrs)
            )
            templates = self._check_response(
                client.get(
                    f"{self.base_url}/v1/api/offertesjabloon/selectlist", headers=hdrs
                )
            )
            users = self._check_response(
                client.get(f"{self.base_url}/v1/api/user/selectlist", headers=hdrs)
            )
            next_nr = self._check_response(
                client.get(f"{self.base_url}/v1/api/offerte/nummer/next", headers=hdrs)
            )
            return {
                "statuses": statuses if isinstance(statuses, list) else [],
                "templates": templates if isinstance(templates, list) else [],
                "users": users if isinstance(users, list) else [],
                "next_quote_number": str(next_nr) if next_nr is not None else "",
            }
        finally:
            if self._http is None:
                client.close()

    def list_quotes(
        self,
        *,
        offset: int = 0,
        limit: int = 50,
        quote_number: str | None = None,
        relation_id: int | None = None,
        status_id: int | None = None,
        assigned_user_id: int | None = None,
        date_from: str | None = None,
        date_to: str | None = None,
        expiration_from: str | None = None,
        expiration_to: str | None = None,
        include_metadata: bool = True,
    ) -> dict[str, Any]:
        """List quotes (offertes) from /v1/api/offerte/gridtable with optional filters and metadata."""
        url = self._build_quotes_query(
            offset=offset,
            limit=limit,
            quote_number=quote_number,
            relation_id=relation_id,
            status_id=status_id,
            assigned_user_id=assigned_user_id,
            date_from=date_from,
            date_to=date_to,
            expiration_from=expiration_from,
            expiration_to=expiration_to,
        )
        client = self._get_sync_client()
        try:
            resp = client.get(url, headers=self._get_headers())
            raw = self._check_response(resp)
            rows = parse_gridtable_rows(raw)
            total_excl = round(sum(float(r.get("totaalExcl") or 0.0) for r in rows), 2)
            total_vat = round(sum(float(r.get("totaalbtw") or 0.0) for r in rows), 2)
            total_incl = round(sum(float(r.get("totaalIncl") or 0.0) for r in rows), 2)
            result: dict[str, Any] = {
                "rowCount": int(raw.get("rowCount", len(rows))),
                "fetchedCount": len(rows),
                "summary": {
                    "total_excl_vat": total_excl,
                    "total_vat": total_vat,
                    "total_incl_vat": total_incl,
                },
                "quotes": rows,
            }
            if include_metadata:
                result["metadata"] = self.get_quote_metadata()
            return result
        finally:
            if self._http is None:
                client.close()

    def get_quote(
        self,
        quote_id: int | None = None,
        quote_number: str | None = None,
    ) -> dict[str, Any]:
        """Fetch full details of a quote by ID or quote_number, including line items and attached files."""
        resolved_id = quote_id
        if resolved_id is None:
            if not quote_number:
                raise ValueError("Either quote_id or quote_number must be provided.")
            listing = self.list_quotes(
                quote_number=quote_number, include_metadata=False
            )
            for q in listing.get("quotes", []):
                if (
                    str(q.get("nummer") or "").strip().lower()
                    == quote_number.strip().lower()
                ):
                    resolved_id = int(q["id"])
                    break
            if resolved_id is None and listing.get("quotes"):
                resolved_id = int(listing["quotes"][0]["id"])
            if resolved_id is None:
                raise WebSessionError(
                    f"No quote found matching quote_number='{quote_number}'"
                )

        qid = int(resolved_id)
        client = self._get_sync_client()
        try:
            hdrs = self._get_headers()
            model = self._check_response(
                client.get(f"{self.base_url}/v1/api/offerte/{qid}", headers=hdrs)
            )
            dashboard = self._check_response(
                client.get(
                    f"{self.base_url}/v1/api/offerte/dashboard/{qid}", headers=hdrs
                )
            )
            in_ex = str((model or {}).get("inEx") or "EX").upper()
            is_incl_str = "true" if in_ex == "IN" else "false"
            regels_raw = self._check_response(
                client.get(
                    f"{self.base_url}/v1/api/offerteregel/gridtable/{qid}"
                    f"?isInclBtw={is_incl_str}&addArtikelVoorraad=false",
                    headers=hdrs,
                )
            )
            files_raw = self._check_response(
                client.get(
                    f"{self.base_url}/v1/api/folder/gekoppeldgridtable"
                    f"?offset=0&limit=50&orderBy=&sortDirection=1&koppelId={qid}&koppelSoort=OF",
                    headers=hdrs,
                )
            )
            items = parse_gridtable_rows(regels_raw)
            attached_files = parse_gridtable_rows(files_raw)
            return {
                "id": qid,
                "quote_number": model.get("nummer") or dashboard.get("nummer"),
                "status": dashboard.get("status"),
                "status_id": model.get("statusId"),
                "relation_id": model.get("relatieId") or dashboard.get("relatieId"),
                "relation_code": dashboard.get("relatieCode"),
                "relation_name": dashboard.get("relatieBedrijf"),
                "date": format_eb_date_dict(model.get("datum"))
                or format_eb_date_dict(dashboard.get("datum")),
                "expiration_date": format_eb_date_dict(model.get("vervaldatum"))
                or format_eb_date_dict(dashboard.get("vervalDatum")),
                "reference": model.get("kenmerk")
                or dashboard.get("kenmerkKlant")
                or "",
                "in_ex_vat": in_ex,
                "template_id": model.get("sjabloonId"),
                "assigned_user_id": model.get("behandelGebruikerId"),
                "assigned_user": dashboard.get("inBehandelingBij"),
                "public_note": model.get("notitiePubliek") or "",
                "internal_note": model.get("notitieIntern") or "",
                "total_excl_vat": float(model.get("totaalExcl") or 0.0),
                "total_vat": float(model.get("totaalBtw") or 0.0),
                "total_incl_vat": float(model.get("totaalIncl") or 0.0),
                "items": items,
                "attached_files": attached_files,
                "model": model,
                "dashboard": dashboard,
            }
        finally:
            if self._http is None:
                client.close()

    def link_file_to_quote(self, quote_id: int, file_id: int) -> dict[str, Any]:
        """Attach a Digital Archive file to a quote via POST /v1/api/folderkoppel/koppel/item (koppelType='OF')."""
        url = f"{self.base_url}/v1/api/folderkoppel/koppel/item"
        payload = {
            "koppelId": int(quote_id),
            "folders": [{"id": int(file_id), "soort": "F"}],
            "koppelType": "OF",
        }
        client = self._get_sync_client()
        try:
            resp = client.post(url, json=payload, headers=self._get_headers())
            return self._check_response(resp)
        finally:
            if self._http is None:
                client.close()

    def create_quote(
        self,
        *,
        relation_id: int,
        items: list[dict[str, Any]] | None = None,
        quote_number: str | None = None,
        date: str | None = None,
        expiration_date: str | None = None,
        expiration_days: int = 30,
        status_id: int | None = None,
        status: str | None = None,
        template_id: int | None = None,
        assigned_user_id: int | None = None,
        in_ex_vat: str = "EX",
        reference: str = "",
        public_note: str = "",
        internal_note: str = "",
        invoice_email_template_id: int | str | None = None,
        archive_file_id: int | None = None,
    ) -> dict[str, Any]:
        """Create a quote (offerte), insert line items, optionally attach an archive PDF, and return full quote."""
        meta = self.get_quote_metadata()
        resolved_status_id = resolve_quote_status_id(
            meta["statuses"], status_id=status_id, status=status
        )
        resolved_number = (
            quote_number.strip()
            if quote_number and quote_number.strip()
            else meta["next_quote_number"]
        )
        if not resolved_number:
            raise WebSessionError(
                "Could not determine quote_number (/v1/api/offerte/nummer/next returned empty)."
            )

        resolved_template_id = template_id
        if resolved_template_id is None:
            active_templates = [
                t for t in meta["templates"] if not t.get("inactief")
            ] or meta["templates"]
            if active_templates and active_templates[0].get("id") is not None:
                resolved_template_id = int(active_templates[0]["id"])
        if resolved_template_id is None:
            raise WebSessionError(
                "No quote template (offertesjabloon) found in e-Boekhouden."
            )

        resolved_user_id = assigned_user_id
        if resolved_user_id is None and meta["users"]:
            resolved_user_id = int(meta["users"][0]["id"])

        datum_dict = parse_eb_date_dict(date, default_offset_days=0)
        verval_dict = parse_eb_date_dict(
            expiration_date, base_date=datum_dict, default_offset_days=expiration_days
        )
        norm_in_ex = "IN" if str(in_ex_vat or "EX").upper() == "IN" else "EX"

        header_payload: dict[str, Any] = {
            "statusId": int(resolved_status_id),
            "nummer": str(resolved_number),
            "behandelGebruikerId": resolved_user_id,
            "relatieId": int(relation_id),
            "kenmerk": str(reference or "")[:50],
            "datum": datum_dict,
            "vervaldatum": verval_dict,
            "sjabloonId": int(resolved_template_id),
            "factuurEmailsjabloonId": (
                invoice_email_template_id
                if invoice_email_template_id is not None
                else ""
            ),
            "notitiePubliek": str(public_note or ""),
            "notitieIntern": str(internal_note or ""),
            "inEx": norm_in_ex,
        }

        client = self._get_sync_client()
        try:
            hdrs = self._get_headers()
            create_resp = self._check_response(
                client.post(
                    f"{self.base_url}/v1/api/offerte",
                    json=header_payload,
                    headers=hdrs,
                )
            )
            created_id = int(
                create_resp["id"]
                if isinstance(create_resp, dict) and "id" in create_resp
                else create_resp
            )

            if items:
                need_ledgers = any(
                    not (it.get("ledger_id") or it.get("grootboekId"))
                    or int(it.get("ledger_id") or it.get("grootboekId") or 0)
                    < 1_000_000
                    for it in items
                )
                ledgers: list[dict[str, Any]] = []
                if need_ledgers:
                    gbr_resp = self._check_response(
                        client.get(
                            f"{self.base_url}/v1/api/grootboekrekening/selectlist/actief/VWBAL",
                            headers=hdrs,
                        )
                    )
                    if isinstance(gbr_resp, list):
                        ledgers = gbr_resp

                for idx, item_data in enumerate(items, start=1):
                    line_payload = build_quote_line_payload(
                        item_data,
                        quote_id=created_id,
                        in_ex_vat=norm_in_ex,
                        volgorde=idx,
                        ledgers=ledgers,
                    )
                    self._check_response(
                        client.post(
                            f"{self.base_url}/v1/api/offerteregel",
                            json=line_payload,
                            headers=hdrs,
                        )
                    )

            if archive_file_id is not None:
                self.link_file_to_quote(
                    quote_id=created_id, file_id=int(archive_file_id)
                )

            return self.get_quote(quote_id=created_id)
        finally:
            if self._http is None:
                client.close()

    def update_quote(
        self,
        *,
        quote_id: int,
        relation_id: int | None = None,
        quote_number: str | None = None,
        date: str | None = None,
        expiration_date: str | None = None,
        status_id: int | None = None,
        status: str | None = None,
        template_id: int | None = None,
        assigned_user_id: int | None = None,
        in_ex_vat: str | None = None,
        reference: str | None = None,
        public_note: str | None = None,
        internal_note: str | None = None,
        items: list[dict[str, Any]] | None = None,
        replace_items: bool = True,
        archive_file_id: int | None = None,
    ) -> dict[str, Any]:
        """Update an existing quote header, optionally replace/append line items or attach an archive file."""
        qid = int(quote_id)
        client = self._get_sync_client()
        try:
            hdrs = self._get_headers()
            existing = self._check_response(
                client.get(f"{self.base_url}/v1/api/offerte/{qid}", headers=hdrs)
            )
            if not isinstance(existing, dict):
                raise WebSessionError(f"Quote {qid} not found.")

            resolved_status_id = existing.get("statusId")
            if status_id is not None or status is not None:
                statuses = self._check_response(
                    client.get(f"{self.base_url}/v1/api/offertestatus", headers=hdrs)
                )
                resolved_status_id = resolve_quote_status_id(
                    statuses if isinstance(statuses, list) else [],
                    status_id=status_id,
                    status=status,
                )

            datum_dict = (
                parse_eb_date_dict(date) if date is not None else existing.get("datum")
            )
            verval_dict = (
                parse_eb_date_dict(expiration_date)
                if expiration_date is not None
                else existing.get("vervaldatum")
            )
            norm_in_ex = (
                ("IN" if str(in_ex_vat).upper() == "IN" else "EX")
                if in_ex_vat is not None
                else str(existing.get("inEx") or "EX")
            )

            update_payload: dict[str, Any] = {
                "id": qid,
                "statusId": int(resolved_status_id or 0),
                "nummer": (
                    str(quote_number)
                    if quote_number is not None
                    else existing.get("nummer")
                ),
                "behandelGebruikerId": (
                    int(assigned_user_id)
                    if assigned_user_id is not None
                    else existing.get("behandelGebruikerId")
                ),
                "relatieId": (
                    int(relation_id)
                    if relation_id is not None
                    else existing.get("relatieId")
                ),
                "kenmerk": (
                    str(reference)[:50]
                    if reference is not None
                    else (existing.get("kenmerk") or "")
                ),
                "datum": datum_dict,
                "vervaldatum": verval_dict,
                "sjabloonId": (
                    int(template_id)
                    if template_id is not None
                    else existing.get("sjabloonId")
                ),
                "factuurEmailsjabloonId": existing.get("factuurEmailsjabloonId", ""),
                "notitiePubliek": (
                    str(public_note)
                    if public_note is not None
                    else (existing.get("notitiePubliek") or "")
                ),
                "notitieIntern": (
                    str(internal_note)
                    if internal_note is not None
                    else (existing.get("notitieIntern") or "")
                ),
                "inEx": norm_in_ex,
            }

            self._check_response(
                client.put(
                    f"{self.base_url}/v1/api/offerte",
                    json=update_payload,
                    headers=hdrs,
                )
            )

            if items is not None:
                is_incl_str = "true" if norm_in_ex == "IN" else "false"
                regels_raw = self._check_response(
                    client.get(
                        f"{self.base_url}/v1/api/offerteregel/gridtable/{qid}"
                        f"?isInclBtw={is_incl_str}&addArtikelVoorraad=false",
                        headers=hdrs,
                    )
                )
                existing_rows = parse_gridtable_rows(regels_raw)
                start_volgorde = len(existing_rows) + 1
                if replace_items and existing_rows:
                    for row in existing_rows:
                        if row.get("id") is not None:
                            self._check_response(
                                client.delete(
                                    f"{self.base_url}/v1/api/offerteregel/{int(row['id'])}",
                                    headers=hdrs,
                                )
                            )
                    start_volgorde = 1

                if items:
                    need_ledgers = any(
                        not (it.get("ledger_id") or it.get("grootboekId"))
                        or int(it.get("ledger_id") or it.get("grootboekId") or 0)
                        < 1_000_000
                        for it in items
                    )
                    ledgers: list[dict[str, Any]] = []
                    if need_ledgers:
                        gbr_resp = self._check_response(
                            client.get(
                                f"{self.base_url}/v1/api/grootboekrekening/selectlist/actief/VWBAL",
                                headers=hdrs,
                            )
                        )
                        if isinstance(gbr_resp, list):
                            ledgers = gbr_resp

                    for idx, item_data in enumerate(items, start=start_volgorde):
                        line_payload = build_quote_line_payload(
                            item_data,
                            quote_id=qid,
                            in_ex_vat=norm_in_ex,
                            volgorde=idx,
                            ledgers=ledgers,
                        )
                        self._check_response(
                            client.post(
                                f"{self.base_url}/v1/api/offerteregel",
                                json=line_payload,
                                headers=hdrs,
                            )
                        )

            if archive_file_id is not None:
                self.link_file_to_quote(quote_id=qid, file_id=int(archive_file_id))

            return self.get_quote(quote_id=qid)
        finally:
            if self._http is None:
                client.close()

    def delete_quote(self, quote_id: int) -> dict[str, Any]:
        """Delete a quote by ID via DELETE /v1/api/offerte/{quote_id}."""
        qid = int(quote_id)
        url = f"{self.base_url}/v1/api/offerte/{qid}"
        client = self._get_sync_client()
        try:
            resp = client.delete(url, headers=self._get_headers())
            result = self._check_response(resp)
            return {
                "quote_id": qid,
                "deleted": True,
                "response": result,
            }
        finally:
            if self._http is None:
                client.close()

    def get_invoice_mail_data(
        self, invoice_id: int, template_id: int | None = None
    ) -> dict[str, Any]:
        """Fetch pre-rendered email template and recipient data for an invoice."""
        if template_id is not None:
            url = f"{self.base_url}/v1/api/factuur/maildata/{int(template_id)}/{int(invoice_id)}"
        else:
            url = f"{self.base_url}/v1/api/factuur/{int(invoice_id)}/maildata"

        client = self._get_sync_client()
        try:
            resp = client.get(url, headers=self._get_headers())
            result = self._check_response(resp)
            return result if isinstance(result, dict) else {}
        finally:
            if self._http is None:
                client.close()

    def send_invoice_email(
        self,
        invoice_id: int,
        recipient_email: str | None = None,
        sender_email: str | None = None,
        sender_name: str | None = None,
        subject: str | None = None,
        body: str | None = None,
        cc_email: str | None = None,
        bcc_email: str | None = None,
        attach_ubl: bool = True,
        email_template_id: int | None = None,
    ) -> dict[str, Any]:
        """Send an invoice by email via POST /v1/api/factuur/mail."""
        mail_data: dict[str, Any] = {}
        if email_template_id is not None or not (recipient_email and subject and body):
            try:
                mail_data = self.get_invoice_mail_data(
                    invoice_id=invoice_id, template_id=email_template_id
                )
            except Exception:
                mail_data = {}

        resolved_recipient = recipient_email
        if not resolved_recipient:
            resolved_recipient = mail_data.get("emailAan")
            if not resolved_recipient and isinstance(mail_data.get("to"), list):
                emails = [
                    str(t["email"])
                    for t in mail_data["to"]
                    if isinstance(t, dict) and t.get("email")
                ]
                if emails:
                    resolved_recipient = ", ".join(emails)

        if not resolved_recipient:
            raise ValueError(
                f"No recipient email address found for invoice {invoice_id}. "
                "Specify recipient_email explicitly."
            )

        resolved_subject = (
            subject or mail_data.get("subject") or f"Factuur {invoice_id}"
        )
        resolved_body = body or mail_data.get("body") or ""
        resolved_from_email = (
            sender_email or mail_data.get("emailVan") or mail_data.get("vanEmail") or ""
        )
        resolved_from_name = (
            sender_name or mail_data.get("naam") or mail_data.get("vanNaam") or ""
        )
        resolved_cc = cc_email or mail_data.get("ccEmail") or mail_data.get("cc") or ""
        resolved_bcc = (
            bcc_email or mail_data.get("bccEmail") or mail_data.get("bcc") or ""
        )

        payload: dict[str, Any] = {
            "factuurId": int(invoice_id),
            "aanEmail": str(resolved_recipient),
            "vanEmail": str(resolved_from_email),
            "vanNaam": str(resolved_from_name),
            "ccEmail": str(resolved_cc),
            "bccEmail": str(resolved_bcc),
            "subject": str(resolved_subject),
            "body": str(resolved_body),
            "factuurUbl": bool(attach_ubl),
            "rememberMessage": False,
            "useEmailSjabloon": False,
            "bijlagen": [],
        }

        url = f"{self.base_url}/v1/api/factuur/mail"
        client = self._get_sync_client()
        try:
            resp = client.post(url, json=payload, headers=self._get_headers())
            result = self._check_response(resp)
            if isinstance(result, dict):
                error_count = result.get("errorCount", 0)
                error_msg = result.get("errorMessage")
                if (error_count and error_count > 0) or error_msg:
                    raise WebSessionError(
                        f"Failed to send invoice email for invoice {invoice_id}: {error_msg or 'errorCount > 0'}"
                    )
            return {
                "success": True,
                "invoice_id": int(invoice_id),
                "recipient_email": str(resolved_recipient),
                "from_email": str(resolved_from_email),
                "from_name": str(resolved_from_name),
                "email_template_id": email_template_id,
                "subject": str(resolved_subject),
                "body": str(resolved_body),
                "attach_ubl": bool(attach_ubl),
                "response": result,
            }
        finally:
            if self._http is None:
                client.close()

    # ---------------- Async Methods ---------------- #

    async def async_get_import_grid(
        self, offset: int = 0, limit: int = 50
    ) -> dict[str, Any]:
        """Async version of get_import_grid."""
        url = f"{self.base_url}/v1/api/import/gridtable?offset={offset}&limit={limit}&orderBy=&sortDirection=1"
        async with self._get_async_client() as client:
            resp = await client.get(url)
            raw = self._check_response(resp)
            return {
                "rowCount": raw.get("rowCount", 0),
                "rows": parse_import_grid(raw),
                "raw": raw,
            }

    async def async_get_mutatie_by_afschrift(
        self, params: dict[str, Any]
    ) -> dict[str, Any]:
        """Async version of get_mutatie_by_afschrift."""
        query_str = urlencode({k: str(v) for k, v in params.items()})
        url = f"{self.base_url}/v1/api/mutatie/getmutatiebyafschrift?{query_str}"
        async with self._get_async_client() as client:
            resp = await client.get(url)
            return self._check_response(resp)

    async def async_link_file_to_mutation(
        self, mutation_id: int, file_id: int
    ) -> dict[str, Any]:
        """Async version of link_file_to_mutation."""
        url = f"{self.base_url}/v1/api/folderkoppel/koppel/item"
        payload = {
            "koppelId": mutation_id,
            "folders": [{"id": file_id, "soort": "F"}],
            "koppelType": "MUT",
        }
        async with self._get_async_client() as client:
            resp = await client.post(url, json=payload)
            return self._check_response(resp)

    async def async_get_archive_folders(self) -> Any:
        """Async version of get_archive_folders."""
        url = f"{self.base_url}/v1/api/folder/directory"
        async with self._get_async_client() as client:
            resp = await client.get(url)
            return self._check_response(resp)

    async def async_get_archive_files(
        self, folder_id: int, include_deleted: bool = False
    ) -> Any:
        """Async version of get_archive_files."""
        inc_del = str(include_deleted).lower()
        url = f"{self.base_url}/v1/api/folder/{folder_id}/filelist?includeDelete={inc_del}"
        async with self._get_async_client() as client:
            resp = await client.get(url)
            return self._check_response(resp)

    async def async_get_recognized_invoice_model(self, file_id: int) -> Any:
        """Async version of get_recognized_invoice_model."""
        url = f"{self.base_url}/v1/api/mutatie/folder/{file_id}/model"
        async with self._get_async_client() as client:
            resp = await client.get(url)
            return self._check_response(resp)

    async def async_get_mutation_model_by_number(self, mutation_number: int) -> Any:
        """Async version of get_mutation_model_by_number."""
        url = f"{self.base_url}/v1/api/mutatie/nr/{mutation_number}/model"
        async with self._get_async_client() as client:
            resp = await client.get(url)
            return self._check_response(resp)

    async def async_save_web_mutation(self, payload: dict[str, Any]) -> Any:
        """Async version of save_web_mutation (POST for create, PUT when mutatie.nr is set)."""
        url = f"{self.base_url}/v1/api/mutatie"
        is_update = bool(payload.get("mutatie", {}).get("nr"))
        normalized = normalize_web_mutation_payload(payload, is_update=is_update)
        async with self._get_async_client() as client:
            if is_update:
                resp = await client.put(url, json=normalized)
            else:
                resp = await client.post(url, json=normalized)
            return self._check_response(resp)

    async def async_move_archive_files(
        self, file_ids: list[int], target_folder_id: int
    ) -> Any:
        """Async version of move_archive_files."""
        url = f"{self.base_url}/v1/api/folder/bulk/update/{target_folder_id}"
        async with self._get_async_client() as client:
            resp = await client.post(url, json=file_ids)
            return self._check_response(resp)

    async def async_create_archive_folder(
        self, name: str, parent_folder_id: int = 0
    ) -> Any:
        """Async version of create_archive_folder."""
        url = f"{self.base_url}/v1/api/folder/directory"
        payload = {"parentFolderId": parent_folder_id, "name": name}
        async with self._get_async_client() as client:
            resp = await client.post(url, json=payload)
            return self._check_response(resp)

    async def async_upload_archive_file(
        self,
        file_path: str | Path,
        folder_id: int = 0,
        file_name: str | None = None,
        overwrite: bool = True,
    ) -> Any:
        """Async version of upload_archive_file."""
        path = _validate_local_file_path(file_path)
        resolved_name = file_name or path.name
        b64_data = base64.b64encode(path.read_bytes()).decode("ascii")
        url = f"{self.base_url}/v1/api/folder/upload"
        payload = {
            "fileName": resolved_name,
            "data": b64_data,
            "overwrite": overwrite,
            "folderId": folder_id,
        }
        async with self._get_async_client() as client:
            resp = await client.post(url, json=payload)
            return self._check_response(resp)

    async def async_delete_web_mutations(
        self, mutation_numbers: list[int]
    ) -> dict[str, Any]:
        """Async version of delete_web_mutations."""
        grid_url = f"{self.base_url}/v1/api/mutatie/gridtable"
        del_url = f"{self.base_url}/v1/api/mutatie/bulk/delete"

        async with self._get_async_client() as client:
            internal_ids: list[int] = []
            resolved_map: dict[int, int] = {}
            for nr in mutation_numbers:
                resp = await client.post(grid_url, json={"filter": {"nr": str(nr)}})
                grid_data = self._check_response(resp)
                rows = grid_data.get("data", []) if isinstance(grid_data, dict) else []
                for row in rows:
                    if (
                        isinstance(row, list)
                        and len(row) >= 2
                        and str(row[1]) == str(nr)
                    ):
                        internal_ids.append(int(row[0]))
                        resolved_map[int(nr)] = int(row[0])
                        break
            if not internal_ids:
                raise WebSessionError(
                    f"No matching internal mutation IDs found for mutation_numbers={mutation_numbers}"
                )
            del_resp = await client.post(del_url, json=internal_ids)
            del_result = self._check_response(del_resp)
            return {
                "mutation_numbers": mutation_numbers,
                "resolved_ids": resolved_map,
                "response": del_result,
            }

    async def async_get_time_projects(
        self, active_only: bool = False
    ) -> list[dict[str, Any]]:
        """Async version of get_time_projects."""
        active_flag = "true" if active_only else "false"
        getall_url = f"{self.base_url}/v1/api/project/getall/{active_flag}"
        grid_url = f"{self.base_url}/v1/api/project/gridtable?offset=0&limit=50&orderBy=&sortDirection=1"

        async with self._get_async_client() as client:
            resp_all = await client.get(getall_url)
            raw_all = self._check_response(resp_all)
            projects = raw_all if isinstance(raw_all, list) else []

            resp_grid = await client.get(grid_url)
            raw_grid = self._check_response(resp_grid)
            grid_rows = parse_gridtable_rows(raw_grid)
            rel_by_id = {
                int(r["id"]): r.get("relatie")
                for r in grid_rows
                if r.get("id") is not None
            }

            result: list[dict[str, Any]] = []
            for p in projects:
                if not isinstance(p, dict):
                    continue
                pid = int(p.get("id") or 0)
                item = dict(p)
                if pid in rel_by_id:
                    item["relatie"] = rel_by_id[pid]
                result.append(item)
            return result

    async def async_get_time_activities(
        self, active_only: bool = False
    ) -> list[dict[str, Any]]:
        """Async version of get_time_activities."""
        active_flag = "true" if active_only else "false"
        url = f"{self.base_url}/v1/api/activiteit/getall/{active_flag}"
        async with self._get_async_client() as client:
            resp = await client.get(url)
            raw = self._check_response(resp)
            return raw if isinstance(raw, list) else []

    async def async_get_time_entries(
        self,
        *,
        status: str = "uninvoiced",
        project_id: int | None = None,
        activity_id: int | None = None,
        period_start: str | None = None,
        period_end: str | None = None,
        include_non_billable: bool = False,
        include_notes: bool = True,
        max_rows: int = 500,
    ) -> dict[str, Any]:
        """Async version of get_time_entries with automatic 50-row pagination."""
        async with self._get_async_client() as client:
            all_rows: list[dict[str, Any]] = []
            offset = 0
            total_row_count = 0
            while len(all_rows) < max_rows:
                page_limit = min(50, max_rows - len(all_rows))
                url = self._build_time_entries_query(
                    offset=offset,
                    limit=page_limit,
                    status=status,
                    project_id=project_id,
                    activity_id=activity_id,
                    period_start=period_start,
                    period_end=period_end,
                    include_non_billable=include_non_billable,
                    include_notes=include_notes,
                )
                resp = await client.get(url)
                raw = self._check_response(resp)
                total_row_count = int(raw.get("rowCount", 0))
                page_rows = parse_gridtable_rows(raw)
                if not page_rows:
                    break
                all_rows.extend(page_rows)
                offset += len(page_rows)
                if offset >= total_row_count or len(page_rows) < 50:
                    break

        projects = await self.async_get_time_projects(active_only=False)
        activities = await self.async_get_time_activities(active_only=False)
        proj_map = {int(p["id"]): p for p in projects if p.get("id") is not None}
        act_map = {str(a["naam"]): a for a in activities if a.get("naam")}

        summary = summarize_time_entries(all_rows, proj_map, act_map)
        return {
            "status_filter": status,
            "rowCount": total_row_count,
            "fetchedCount": len(all_rows),
            "summary": summary,
            "rows": all_rows,
        }

    async def async_get_time_project(self, project_id: int) -> dict[str, Any]:
        """Fetch a single time project via GET /v1/api/project/{project_id}."""
        url = f"{self.base_url}/v1/api/project/{int(project_id)}"
        async with self._get_async_client() as client:
            resp = await client.get(url)
            return self._check_response(resp)

    async def async_create_time_project(
        self,
        *,
        name: str,
        relation_id: int | None = None,
        active: bool = True,
        invoice_template_id: int | None = None,
        invoicing_method: int = 1,
        group_by: int = 0,
        description_type: int = 1,
        hourly_rate: float = 0.0,
        hourly_rate_in_ex: str = "EX",
        hourly_rate_ledger_id: int | None = None,
        hourly_rate_vat_code: str | None = None,
        km_rate: float = 0.0,
        km_rate_in_ex: str = "EX",
        km_rate_ledger_id: int | None = None,
        km_rate_vat_code: str | None = None,
        cost_center_id: int = 0,
        notes: str = "",
        limit_enabled: bool = False,
        limit_hours: float = 0.0,
        limit_type: int = 0,
        alert_percentage: int = 0,
        alert_user_ids: list[int] | None = None,
    ) -> dict[str, Any]:
        """Create a time project via POST /v1/api/project."""
        need_ledgers = (
            hourly_rate_ledger_id is not None and hourly_rate_ledger_id < 1_000_000
        ) or (km_rate_ledger_id is not None and km_rate_ledger_id < 1_000_000)
        ledgers: list[dict[str, Any]] = []
        async with self._get_async_client() as client:
            if need_ledgers:
                resp_gbr = await client.get(
                    f"{self.base_url}/v1/api/grootboekrekening/selectlist/actief/VWBAL"
                )
                gbr_resp = self._check_response(resp_gbr)
                if isinstance(gbr_resp, list):
                    ledgers = gbr_resp

            resolved_hr_ledger = hourly_rate_ledger_id
            if resolved_hr_ledger is not None and resolved_hr_ledger < 1_000_000:
                resolved_hr_ledger = resolve_revenue_ledger_id(
                    ledgers,
                    ledger_id=hourly_rate_ledger_id,
                    vat_code=hourly_rate_vat_code or "BI_EU_VERK_D",
                )

            resolved_km_ledger = km_rate_ledger_id
            if resolved_km_ledger is not None and resolved_km_ledger < 1_000_000:
                resolved_km_ledger = resolve_revenue_ledger_id(
                    ledgers,
                    ledger_id=km_rate_ledger_id,
                    vat_code=km_rate_vat_code or "BI_EU_VERK_D",
                )

            payload: dict[str, Any] = {
                "id": 0,
                "naam": str(name),
                "actief": bool(active),
                "relatieId": int(relation_id) if relation_id is not None else 0,
                "factuurSjabloonId": (
                    int(invoice_template_id) if invoice_template_id is not None else 0
                ),
                "factuurWijze": int(invoicing_method),
                "factuurGroeperenOp": int(group_by),
                "factuurOmschrijvingType": int(description_type),
                "uurtarief": float(hourly_rate),
                "uurtariefInEx": (
                    "IN" if str(hourly_rate_in_ex).upper() == "IN" else "EX"
                ),
                "uurtariefGrootboekrekeningId": (
                    int(resolved_hr_ledger) if resolved_hr_ledger else 0
                ),
                "uurtariefBtwCode": str(hourly_rate_vat_code or ""),
                "kmtarief": float(km_rate),
                "kmtariefInEx": "IN" if str(km_rate_in_ex).upper() == "IN" else "EX",
                "kmtariefGrootboekrekeningId": (
                    int(resolved_km_ledger) if resolved_km_ledger else 0
                ),
                "kmtariefBtwCode": str(km_rate_vat_code or ""),
                "kostenplaatsId": int(cost_center_id or 0),
                "notities": str(notes or ""),
                "stelLimietIn": bool(limit_enabled),
                "limiet": float(limit_hours),
                "limietType": int(limit_type),
                "stuurMeldingBijPercentage": int(alert_percentage),
                "stuurMeldingGebruikerIds": alert_user_ids or [],
            }
            url = f"{self.base_url}/v1/api/project"
            resp = await client.post(url, json=payload)
            result = self._check_response(resp)
            return (
                result
                if isinstance(result, dict)
                else {"id": result, "project": payload}
            )

    async def async_update_time_project(
        self,
        project_id: int,
        *,
        name: str | None = None,
        active: bool | None = None,
        relation_id: int | None = None,
        invoice_template_id: int | None = None,
        invoicing_method: int | None = None,
        group_by: int | None = None,
        description_type: int | None = None,
        hourly_rate: float | None = None,
        hourly_rate_in_ex: str | None = None,
        hourly_rate_ledger_id: int | None = None,
        hourly_rate_vat_code: str | None = None,
        km_rate: float | None = None,
        km_rate_in_ex: str | None = None,
        km_rate_ledger_id: int | None = None,
        km_rate_vat_code: str | None = None,
        cost_center_id: int | None = None,
        notes: str | None = None,
        limit_enabled: bool | None = None,
        limit_hours: float | None = None,
        limit_type: int | None = None,
        alert_percentage: int | None = None,
        alert_user_ids: list[int] | None = None,
    ) -> dict[str, Any]:
        """Update a time project via PUT /v1/api/project."""
        current = await self.async_get_time_project(project_id)
        payload = dict(current)

        need_ledgers = (
            hourly_rate_ledger_id is not None and hourly_rate_ledger_id < 1_000_000
        ) or (km_rate_ledger_id is not None and km_rate_ledger_id < 1_000_000)
        ledgers: list[dict[str, Any]] = []
        async with self._get_async_client() as client:
            if need_ledgers:
                resp_gbr = await client.get(
                    f"{self.base_url}/v1/api/grootboekrekening/selectlist/actief/VWBAL"
                )
                gbr_resp = self._check_response(resp_gbr)
                if isinstance(gbr_resp, list):
                    ledgers = gbr_resp

            if name is not None:
                payload["naam"] = str(name)
            if active is not None:
                payload["actief"] = bool(active)
            if relation_id is not None:
                payload["relatieId"] = int(relation_id)
            if invoice_template_id is not None:
                payload["factuurSjabloonId"] = int(invoice_template_id)
            if invoicing_method is not None:
                payload["factuurWijze"] = int(invoicing_method)
            if group_by is not None:
                payload["factuurGroeperenOp"] = int(group_by)
            if description_type is not None:
                payload["factuurOmschrijvingType"] = int(description_type)
            if hourly_rate is not None:
                payload["uurtarief"] = float(hourly_rate)
            if hourly_rate_in_ex is not None:
                payload["uurtariefInEx"] = (
                    "IN" if str(hourly_rate_in_ex).upper() == "IN" else "EX"
                )
            if hourly_rate_ledger_id is not None:
                hr_lid = hourly_rate_ledger_id
                if hr_lid < 1_000_000:
                    hr_lid = resolve_revenue_ledger_id(
                        ledgers,
                        ledger_id=hr_lid,
                        vat_code=hourly_rate_vat_code
                        or payload.get("uurtariefBtwCode")
                        or "BI_EU_VERK_D",
                    )
                payload["uurtariefGrootboekrekeningId"] = int(hr_lid)
            if hourly_rate_vat_code is not None:
                payload["uurtariefBtwCode"] = str(hourly_rate_vat_code)
            if km_rate is not None:
                payload["kmtarief"] = float(km_rate)
            if km_rate_in_ex is not None:
                payload["kmtariefInEx"] = (
                    "IN" if str(km_rate_in_ex).upper() == "IN" else "EX"
                )
            if km_rate_ledger_id is not None:
                km_lid = km_rate_ledger_id
                if km_lid < 1_000_000:
                    km_lid = resolve_revenue_ledger_id(
                        ledgers,
                        ledger_id=km_lid,
                        vat_code=km_rate_vat_code
                        or payload.get("kmtariefBtwCode")
                        or "BI_EU_VERK_D",
                    )
                payload["kmtariefGrootboekrekeningId"] = int(km_lid)
            if km_rate_vat_code is not None:
                payload["kmtariefBtwCode"] = str(km_rate_vat_code)
            if cost_center_id is not None:
                payload["kostenplaatsId"] = int(cost_center_id)
            if notes is not None:
                payload["notities"] = str(notes)
            if limit_enabled is not None:
                payload["stelLimietIn"] = bool(limit_enabled)
            if limit_hours is not None:
                payload["limiet"] = float(limit_hours)
            if limit_type is not None:
                payload["limietType"] = int(limit_type)
            if alert_percentage is not None:
                payload["stuurMeldingBijPercentage"] = int(alert_percentage)
            if alert_user_ids is not None:
                payload["stuurMeldingGebruikerIds"] = alert_user_ids

            url = f"{self.base_url}/v1/api/project"
            resp = await client.put(url, json=payload)
            result = self._check_response(resp)
            return (
                result
                if isinstance(result, dict)
                else {"id": int(project_id), "project": payload}
            )

    async def async_get_time_entry(self, entry_id: int) -> dict[str, Any]:
        """Fetch a single time entry via GET /v1/api/uur/{entry_id}."""
        url = f"{self.base_url}/v1/api/uur/{int(entry_id)}"
        async with self._get_async_client() as client:
            resp = await client.get(url)
            return self._check_response(resp)

    async def async_create_time_entry(
        self,
        *,
        project_id: int,
        activity_id: int,
        hours: float,
        date: str | dict[str, int] | None = None,
        employee_id: int | None = None,
        notes: str = "",
        billable: bool = True,
        kilometers: float = 0.0,
    ) -> dict[str, Any]:
        """Create a time entry via POST /v1/api/uur."""
        resolved_emp_id = employee_id
        async with self._get_async_client() as client:
            if resolved_emp_id is None:
                try:
                    users_resp = self._check_response(
                        await client.get(f"{self.base_url}/v1/api/user/selectlist")
                    )
                    if (
                        isinstance(users_resp, list)
                        and users_resp
                        and users_resp[0].get("id")
                    ):
                        resolved_emp_id = int(users_resp[0]["id"])
                except Exception:
                    resolved_emp_id = 0

            datum_dict = parse_eb_date_dict(date, default_offset_days=0)
            payload: dict[str, Any] = {
                "id": 0,
                "datum": datum_dict,
                "gebruikerId": int(resolved_emp_id or 0),
                "projectId": int(project_id),
                "activiteitId": int(activity_id),
                "aantalUren": float(hours),
                "opmerkingen": str(notes or ""),
                "aantalKilometers": float(kilometers or 0.0),
            }
            url = f"{self.base_url}/v1/api/uur"
            resp = await client.post(url, json=payload)
            result = self._check_response(resp)
            return (
                result if isinstance(result, dict) else {"id": result, "entry": payload}
            )

    async def async_update_time_entry(
        self,
        entry_id: int,
        *,
        date: str | dict[str, int] | None = None,
        hours: float | None = None,
        project_id: int | None = None,
        activity_id: int | None = None,
        employee_id: int | None = None,
        notes: str | None = None,
        billable: bool | None = None,
        kilometers: float | None = None,
    ) -> dict[str, Any]:
        """Update an existing time entry via PUT /v1/api/uur."""
        current = await self.async_get_time_entry(entry_id)
        payload = dict(current)
        if date is not None:
            payload["datum"] = parse_eb_date_dict(date)
        if hours is not None:
            payload["aantalUren"] = float(hours)
            payload.pop("aantal", None)
        if project_id is not None:
            payload["projectId"] = int(project_id)
        if activity_id is not None:
            payload["activiteitId"] = int(activity_id)
        if employee_id is not None:
            payload["gebruikerId"] = int(employee_id)
            payload.pop("medewerkerId", None)
        if notes is not None:
            payload["opmerkingen"] = str(notes)
        if kilometers is not None:
            payload["aantalKilometers"] = float(kilometers)
            payload.pop("kilometers", None)

        url = f"{self.base_url}/v1/api/uur"
        async with self._get_async_client() as client:
            resp = await client.put(url, json=payload)
            result = self._check_response(resp)
            return (
                result
                if isinstance(result, dict)
                else {"id": int(entry_id), "entry": payload}
            )

    async def async_delete_time_entry(self, entry_id: int) -> dict[str, Any]:
        """Delete a time entry via DELETE /v1/api/uur/{entry_id}."""
        url = f"{self.base_url}/v1/api/uur/{int(entry_id)}"
        async with self._get_async_client() as client:
            resp = await client.delete(url)
            res = self._check_response(resp)
            return {"success": True, "entry_id": int(entry_id), "response": res}

    async def async_invoice_time_entries(
        self,
        entry_ids: list[int],
        *,
        date: str | None = None,
        group_by: int = 4,
        description_type: int = 2,
        process_directly: bool = True,
        send_directly: bool = False,
        reference: str | None = None,
        invoice_text: str | None = None,
    ) -> dict[str, Any]:
        """Convert time entries into an invoice via POST /v1/api/uur/factureren."""
        if date:
            date_str = format_eb_date_dict(parse_eb_date_dict(date)) or str(date)[:10]
        else:
            date_str = dt.date.today().isoformat()

        payload: dict[str, Any] = {
            "ids": [int(eid) for eid in entry_ids],
            "groeperenOp": int(group_by),
            "datum": date_str,
            "omschrijvingType": int(description_type),
            "verwerkDirect": bool(process_directly),
            "verstuurDirect": bool(send_directly),
        }
        url = f"{self.base_url}/v1/api/uur/factureren"
        async with self._get_async_client() as client:
            resp = await client.post(url, json=payload)
            result = self._check_response(resp)

        if isinstance(result, dict):
            error_count = result.get("errorCount", 0)
            error_messages = result.get("errorMessages") or []
            if error_count > 0 or error_messages:
                raise WebSessionError(
                    f"Failed to invoice time entries: {', '.join(str(m) for m in error_messages) or 'errorCount > 0'}"
                )

        created_ids: list[int] = []
        if isinstance(result, dict) and isinstance(result.get("ids"), list):
            created_ids = [int(i) for i in result["ids"]]

        updated_invoices: list[dict[str, Any]] = []
        if (reference is not None or invoice_text is not None) and created_ids:
            for inv_id in created_ids:
                upd = await self.async_update_invoice(
                    invoice_id=inv_id,
                    reference=reference,
                    invoice_text=invoice_text,
                )
                updated_invoices.append(upd)

        return {
            "success": True,
            "invoice_ids": created_ids,
            "reference": reference,
            "invoice_text": invoice_text,
            "response": result,
            "updated_invoices": updated_invoices,
        }

    async def async_get_invoice_items(self, invoice_id: int) -> list[dict[str, Any]]:
        """Async version of get_invoice_items."""
        url = f"{self.base_url}/v1/api/factuuritem/griditems?factid={int(invoice_id)}"
        async with self._get_async_client() as client:
            resp = await client.get(url)
            raw = self._check_response(resp)
            return _sort_invoice_items(raw) if isinstance(raw, list) else []

    async def async_get_invoice_model(self, invoice_id: int) -> dict[str, Any]:
        """Async version of get_invoice_model."""
        async with self._get_async_client() as client:
            header_raw = self._check_response(
                await client.get(f"{self.base_url}/v1/api/factuur/{int(invoice_id)}")
            )
            items_raw = self._check_response(
                await client.get(
                    f"{self.base_url}/v1/api/factuuritem/griditems?factid={int(invoice_id)}"
                )
            )
            factuur_obj = self._extract_factuur_header(header_raw)
            items = (
                _sort_invoice_items(items_raw) if isinstance(items_raw, list) else []
            )
            return {
                "invoice_id": int(invoice_id),
                "factuur": factuur_obj,
                "items": items,
            }

    async def async_update_invoice(
        self,
        invoice_id: int,
        *,
        reference: str | None = None,
        invoice_text: str | None = None,
        date: str | None = None,
        payment_term_days: int | None = None,
        template_id: int | None = None,
        internal_note: str | None = None,
        in_ex_vat: str | None = None,
        items: list[dict[str, Any]] | None = None,
        replace_items: bool = True,
        add_items: list[dict[str, Any]] | None = None,
        update_items: list[dict[str, Any]] | None = None,
        delete_item_ids: list[int] | None = None,
        delete_item_codes: list[str] | None = None,
        delete_item_indices: list[int] | None = None,
    ) -> dict[str, Any]:
        """Async version of update_invoice (header and/or line-item updates via PUT /v1/api/factuur/model)."""
        has_item_ops = self._has_invoice_item_operations(
            items=items,
            add_items=add_items,
            update_items=update_items,
            delete_item_ids=delete_item_ids,
            delete_item_codes=delete_item_codes,
            delete_item_indices=delete_item_indices,
        )
        async with self._get_async_client() as client:
            get_url = f"{self.base_url}/v1/api/factuur/{int(invoice_id)}"
            resp = await client.get(get_url)
            raw_data = self._check_response(resp)

            factuur_obj = self._apply_invoice_header_updates(
                self._extract_factuur_header(raw_data),
                reference=reference,
                invoice_text=invoice_text,
                date=date,
                payment_term_days=payment_term_days,
                template_id=template_id,
                internal_note=internal_note,
                in_ex_vat=in_ex_vat,
            )

            factuur_items_diff: dict[str, list[Any]] | None = None
            final_items: list[dict[str, Any]] | None = None
            totals: dict[str, float] | None = None

            if has_item_ops:
                grid_url = f"{self.base_url}/v1/api/factuuritem/griditems?factid={int(invoice_id)}"
                grid_raw = self._check_response(await client.get(grid_url))
                existing_raw_items = grid_raw if isinstance(grid_raw, list) else []

                ledgers: list[dict[str, Any]] = []
                if self._needs_invoice_ledger_lookup(
                    items=items, add_items=add_items, update_items=update_items
                ):
                    try:
                        gbr_resp = self._check_response(
                            await client.get(
                                f"{self.base_url}/v1/api/grootboekrekening/selectlist/actief/VWBAL"
                            )
                        )
                        if isinstance(gbr_resp, list):
                            ledgers = gbr_resp
                    except WebSessionError:
                        if not any(
                            ex.get("grootboekId") is not None
                            for ex in existing_raw_items
                        ):
                            raise

                model_payload, final_items, totals = (
                    self._finalize_invoice_update_payload(
                        factuur_obj,
                        existing_raw_items,
                        invoice_id=int(invoice_id),
                        ledgers=ledgers,
                        items=items,
                        replace_items=replace_items,
                        add_items=add_items,
                        update_items=update_items,
                        delete_item_ids=delete_item_ids,
                        delete_item_codes=delete_item_codes,
                        delete_item_indices=delete_item_indices,
                    )
                )
                factuur_items_diff = model_payload["factuurItems"]
            else:
                model_payload = {
                    "factuur": factuur_obj,
                    "factuurItems": {"insert": [], "update": [], "delete": []},
                }

            put_url = f"{self.base_url}/v1/api/factuur/model"
            put_resp = await client.put(put_url, json=model_payload)
            model_res = self._check_response(put_resp)

            # Schedule PDF regeneration
            sched_url = f"{self.base_url}/v1/api/factuur/pdfinvoiceschedule?factuurId={int(invoice_id)}"
            try:
                sched_resp = await client.get(sched_url)
                self._check_response(sched_resp)
            except Exception as sched_err:
                logger.warning(
                    "Could not schedule PDF invoice regeneration: %s", sched_err
                )

            return self._build_invoice_update_response(
                invoice_id=int(invoice_id),
                factuur_obj=factuur_obj,
                model_res=model_res,
                has_item_ops=has_item_ops,
                factuur_items_diff=factuur_items_diff,
                final_items=final_items,
                totals=totals,
            )

    async def async_get_quote_metadata(self) -> dict[str, Any]:
        """Async version of get_quote_metadata."""
        async with self._get_async_client() as client:
            statuses = self._check_response(
                await client.get(f"{self.base_url}/v1/api/offertestatus")
            )
            templates = self._check_response(
                await client.get(f"{self.base_url}/v1/api/offertesjabloon/selectlist")
            )
            users = self._check_response(
                await client.get(f"{self.base_url}/v1/api/user/selectlist")
            )
            next_nr = self._check_response(
                await client.get(f"{self.base_url}/v1/api/offerte/nummer/next")
            )
            return {
                "statuses": statuses if isinstance(statuses, list) else [],
                "templates": templates if isinstance(templates, list) else [],
                "users": users if isinstance(users, list) else [],
                "next_quote_number": str(next_nr) if next_nr is not None else "",
            }

    async def async_list_quotes(
        self,
        *,
        offset: int = 0,
        limit: int = 50,
        quote_number: str | None = None,
        relation_id: int | None = None,
        status_id: int | None = None,
        assigned_user_id: int | None = None,
        date_from: str | None = None,
        date_to: str | None = None,
        expiration_from: str | None = None,
        expiration_to: str | None = None,
        include_metadata: bool = True,
    ) -> dict[str, Any]:
        """Async version of list_quotes."""
        url = self._build_quotes_query(
            offset=offset,
            limit=limit,
            quote_number=quote_number,
            relation_id=relation_id,
            status_id=status_id,
            assigned_user_id=assigned_user_id,
            date_from=date_from,
            date_to=date_to,
            expiration_from=expiration_from,
            expiration_to=expiration_to,
        )
        async with self._get_async_client() as client:
            resp = await client.get(url)
            raw = self._check_response(resp)

        rows = parse_gridtable_rows(raw)
        total_excl = round(sum(float(r.get("totaalExcl") or 0.0) for r in rows), 2)
        total_vat = round(sum(float(r.get("totaalbtw") or 0.0) for r in rows), 2)
        total_incl = round(sum(float(r.get("totaalIncl") or 0.0) for r in rows), 2)
        result: dict[str, Any] = {
            "rowCount": int(raw.get("rowCount", len(rows))),
            "fetchedCount": len(rows),
            "summary": {
                "total_excl_vat": total_excl,
                "total_vat": total_vat,
                "total_incl_vat": total_incl,
            },
            "quotes": rows,
        }
        if include_metadata:
            result["metadata"] = await self.async_get_quote_metadata()
        return result

    async def async_get_quote(
        self,
        quote_id: int | None = None,
        quote_number: str | None = None,
    ) -> dict[str, Any]:
        """Async version of get_quote."""
        resolved_id = quote_id
        if resolved_id is None:
            if not quote_number:
                raise ValueError("Either quote_id or quote_number must be provided.")
            listing = await self.async_list_quotes(
                quote_number=quote_number, include_metadata=False
            )
            for q in listing.get("quotes", []):
                if (
                    str(q.get("nummer") or "").strip().lower()
                    == quote_number.strip().lower()
                ):
                    resolved_id = int(q["id"])
                    break
            if resolved_id is None and listing.get("quotes"):
                resolved_id = int(listing["quotes"][0]["id"])
            if resolved_id is None:
                raise WebSessionError(
                    f"No quote found matching quote_number='{quote_number}'"
                )

        qid = int(resolved_id)

        async with self._get_async_client() as client:
            model = self._check_response(
                await client.get(f"{self.base_url}/v1/api/offerte/{qid}")
            )
            dashboard = self._check_response(
                await client.get(f"{self.base_url}/v1/api/offerte/dashboard/{qid}")
            )
            in_ex = str((model or {}).get("inEx") or "EX").upper()
            is_incl_str = "true" if in_ex == "IN" else "false"
            regels_raw = self._check_response(
                await client.get(
                    f"{self.base_url}/v1/api/offerteregel/gridtable/{qid}"
                    f"?isInclBtw={is_incl_str}&addArtikelVoorraad=false"
                )
            )
            files_raw = self._check_response(
                await client.get(
                    f"{self.base_url}/v1/api/folder/gekoppeldgridtable"
                    f"?offset=0&limit=50&orderBy=&sortDirection=1&koppelId={qid}&koppelSoort=OF"
                )
            )
            items = parse_gridtable_rows(regels_raw)
            attached_files = parse_gridtable_rows(files_raw)
            return {
                "id": qid,
                "quote_number": model.get("nummer") or dashboard.get("nummer"),
                "status": dashboard.get("status"),
                "status_id": model.get("statusId"),
                "relation_id": model.get("relatieId") or dashboard.get("relatieId"),
                "relation_code": dashboard.get("relatieCode"),
                "relation_name": dashboard.get("relatieBedrijf"),
                "date": format_eb_date_dict(model.get("datum"))
                or format_eb_date_dict(dashboard.get("datum")),
                "expiration_date": format_eb_date_dict(model.get("vervaldatum"))
                or format_eb_date_dict(dashboard.get("vervalDatum")),
                "reference": model.get("kenmerk")
                or dashboard.get("kenmerkKlant")
                or "",
                "in_ex_vat": in_ex,
                "template_id": model.get("sjabloonId"),
                "assigned_user_id": model.get("behandelGebruikerId"),
                "assigned_user": dashboard.get("inBehandelingBij"),
                "public_note": model.get("notitiePubliek") or "",
                "internal_note": model.get("notitieIntern") or "",
                "total_excl_vat": float(model.get("totaalExcl") or 0.0),
                "total_vat": float(model.get("totaalBtw") or 0.0),
                "total_incl_vat": float(model.get("totaalIncl") or 0.0),
                "items": items,
                "attached_files": attached_files,
                "model": model,
                "dashboard": dashboard,
            }

    async def async_link_file_to_quote(
        self, quote_id: int, file_id: int
    ) -> dict[str, Any]:
        """Async version of link_file_to_quote."""
        url = f"{self.base_url}/v1/api/folderkoppel/koppel/item"
        payload = {
            "koppelId": int(quote_id),
            "folders": [{"id": int(file_id), "soort": "F"}],
            "koppelType": "OF",
        }
        async with self._get_async_client() as client:
            resp = await client.post(url, json=payload)
            return self._check_response(resp)

    async def async_create_quote(
        self,
        *,
        relation_id: int,
        items: list[dict[str, Any]] | None = None,
        quote_number: str | None = None,
        date: str | None = None,
        expiration_date: str | None = None,
        expiration_days: int = 30,
        status_id: int | None = None,
        status: str | None = None,
        template_id: int | None = None,
        assigned_user_id: int | None = None,
        in_ex_vat: str = "EX",
        reference: str = "",
        public_note: str = "",
        internal_note: str = "",
        invoice_email_template_id: int | str | None = None,
        archive_file_id: int | None = None,
    ) -> dict[str, Any]:
        """Async version of create_quote."""
        meta = await self.async_get_quote_metadata()
        resolved_status_id = resolve_quote_status_id(
            meta["statuses"], status_id=status_id, status=status
        )
        resolved_number = (
            quote_number.strip()
            if quote_number and quote_number.strip()
            else meta["next_quote_number"]
        )
        if not resolved_number:
            raise WebSessionError(
                "Could not determine quote_number (/v1/api/offerte/nummer/next returned empty)."
            )

        resolved_template_id = template_id
        if resolved_template_id is None:
            active_templates = [
                t for t in meta["templates"] if not t.get("inactief")
            ] or meta["templates"]
            if active_templates and active_templates[0].get("id") is not None:
                resolved_template_id = int(active_templates[0]["id"])
        if resolved_template_id is None:
            raise WebSessionError(
                "No quote template (offertesjabloon) found in e-Boekhouden."
            )

        resolved_user_id = assigned_user_id
        if resolved_user_id is None and meta["users"]:
            resolved_user_id = int(meta["users"][0]["id"])

        datum_dict = parse_eb_date_dict(date, default_offset_days=0)
        verval_dict = parse_eb_date_dict(
            expiration_date, base_date=datum_dict, default_offset_days=expiration_days
        )
        norm_in_ex = "IN" if str(in_ex_vat or "EX").upper() == "IN" else "EX"

        header_payload: dict[str, Any] = {
            "statusId": int(resolved_status_id),
            "nummer": str(resolved_number),
            "behandelGebruikerId": resolved_user_id,
            "relatieId": int(relation_id),
            "kenmerk": str(reference or "")[:50],
            "datum": datum_dict,
            "vervaldatum": verval_dict,
            "sjabloonId": int(resolved_template_id),
            "factuurEmailsjabloonId": (
                invoice_email_template_id
                if invoice_email_template_id is not None
                else ""
            ),
            "notitiePubliek": str(public_note or ""),
            "notitieIntern": str(internal_note or ""),
            "inEx": norm_in_ex,
        }

        async with self._get_async_client() as client:
            create_resp = self._check_response(
                await client.post(
                    f"{self.base_url}/v1/api/offerte",
                    json=header_payload,
                )
            )
            created_id = int(
                create_resp["id"]
                if isinstance(create_resp, dict) and "id" in create_resp
                else create_resp
            )

            if items:
                need_ledgers = any(
                    not (it.get("ledger_id") or it.get("grootboekId"))
                    or int(it.get("ledger_id") or it.get("grootboekId") or 0)
                    < 1_000_000
                    for it in items
                )
                ledgers: list[dict[str, Any]] = []
                if need_ledgers:
                    gbr_resp = self._check_response(
                        await client.get(
                            f"{self.base_url}/v1/api/grootboekrekening/selectlist/actief/VWBAL"
                        )
                    )
                    if isinstance(gbr_resp, list):
                        ledgers = gbr_resp

                for idx, item_data in enumerate(items, start=1):
                    line_payload = build_quote_line_payload(
                        item_data,
                        quote_id=created_id,
                        in_ex_vat=norm_in_ex,
                        volgorde=idx,
                        ledgers=ledgers,
                    )
                    self._check_response(
                        await client.post(
                            f"{self.base_url}/v1/api/offerteregel",
                            json=line_payload,
                        )
                    )

        if archive_file_id is not None:
            await self.async_link_file_to_quote(
                quote_id=created_id, file_id=int(archive_file_id)
            )

        return await self.async_get_quote(quote_id=created_id)

    async def async_update_quote(
        self,
        *,
        quote_id: int,
        relation_id: int | None = None,
        quote_number: str | None = None,
        date: str | None = None,
        expiration_date: str | None = None,
        status_id: int | None = None,
        status: str | None = None,
        template_id: int | None = None,
        assigned_user_id: int | None = None,
        in_ex_vat: str | None = None,
        reference: str | None = None,
        public_note: str | None = None,
        internal_note: str | None = None,
        items: list[dict[str, Any]] | None = None,
        replace_items: bool = True,
        archive_file_id: int | None = None,
    ) -> dict[str, Any]:
        """Async version of update_quote."""
        qid = int(quote_id)

        async with self._get_async_client() as client:
            existing = self._check_response(
                await client.get(f"{self.base_url}/v1/api/offerte/{qid}")
            )
            if not isinstance(existing, dict):
                raise WebSessionError(f"Quote {qid} not found.")

            resolved_status_id = existing.get("statusId")
            if status_id is not None or status is not None:
                statuses = self._check_response(
                    await client.get(f"{self.base_url}/v1/api/offertestatus")
                )
                resolved_status_id = resolve_quote_status_id(
                    statuses if isinstance(statuses, list) else [],
                    status_id=status_id,
                    status=status,
                )

            datum_dict = (
                parse_eb_date_dict(date) if date is not None else existing.get("datum")
            )
            verval_dict = (
                parse_eb_date_dict(expiration_date)
                if expiration_date is not None
                else existing.get("vervaldatum")
            )
            norm_in_ex = (
                ("IN" if str(in_ex_vat).upper() == "IN" else "EX")
                if in_ex_vat is not None
                else str(existing.get("inEx") or "EX")
            )

            update_payload: dict[str, Any] = {
                "id": qid,
                "statusId": int(resolved_status_id or 0),
                "nummer": (
                    str(quote_number)
                    if quote_number is not None
                    else existing.get("nummer")
                ),
                "behandelGebruikerId": (
                    int(assigned_user_id)
                    if assigned_user_id is not None
                    else existing.get("behandelGebruikerId")
                ),
                "relatieId": (
                    int(relation_id)
                    if relation_id is not None
                    else existing.get("relatieId")
                ),
                "kenmerk": (
                    str(reference)[:50]
                    if reference is not None
                    else (existing.get("kenmerk") or "")
                ),
                "datum": datum_dict,
                "vervaldatum": verval_dict,
                "sjabloonId": (
                    int(template_id)
                    if template_id is not None
                    else existing.get("sjabloonId")
                ),
                "factuurEmailsjabloonId": existing.get("factuurEmailsjabloonId", ""),
                "notitiePubliek": (
                    str(public_note)
                    if public_note is not None
                    else (existing.get("notitiePubliek") or "")
                ),
                "notitieIntern": (
                    str(internal_note)
                    if internal_note is not None
                    else (existing.get("notitieIntern") or "")
                ),
                "inEx": norm_in_ex,
            }

            self._check_response(
                await client.put(
                    f"{self.base_url}/v1/api/offerte",
                    json=update_payload,
                )
            )

            if items is not None:
                is_incl_str = "true" if norm_in_ex == "IN" else "false"
                regels_raw = self._check_response(
                    await client.get(
                        f"{self.base_url}/v1/api/offerteregel/gridtable/{qid}"
                        f"?isInclBtw={is_incl_str}&addArtikelVoorraad=false"
                    )
                )
                existing_rows = parse_gridtable_rows(regels_raw)
                start_volgorde = len(existing_rows) + 1
                if replace_items and existing_rows:
                    for row in existing_rows:
                        if row.get("id") is not None:
                            self._check_response(
                                await client.delete(
                                    f"{self.base_url}/v1/api/offerteregel/{int(row['id'])}"
                                )
                            )
                    start_volgorde = 1

                if items:
                    need_ledgers = any(
                        not (it.get("ledger_id") or it.get("grootboekId"))
                        or int(it.get("ledger_id") or it.get("grootboekId") or 0)
                        < 1_000_000
                        for it in items
                    )
                    ledgers: list[dict[str, Any]] = []
                    if need_ledgers:
                        gbr_resp = self._check_response(
                            await client.get(
                                f"{self.base_url}/v1/api/grootboekrekening/selectlist/actief/VWBAL"
                            )
                        )
                        if isinstance(gbr_resp, list):
                            ledgers = gbr_resp

                    for idx, item_data in enumerate(items, start=start_volgorde):
                        line_payload = build_quote_line_payload(
                            item_data,
                            quote_id=qid,
                            in_ex_vat=norm_in_ex,
                            volgorde=idx,
                            ledgers=ledgers,
                        )
                        self._check_response(
                            await client.post(
                                f"{self.base_url}/v1/api/offerteregel",
                                json=line_payload,
                            )
                        )

        if archive_file_id is not None:
            await self.async_link_file_to_quote(
                quote_id=qid, file_id=int(archive_file_id)
            )

        return await self.async_get_quote(quote_id=qid)

    async def async_delete_quote(self, quote_id: int) -> dict[str, Any]:
        """Async version of delete_quote."""
        qid = int(quote_id)
        url = f"{self.base_url}/v1/api/offerte/{qid}"
        async with self._get_async_client() as client:
            resp = await client.delete(url)
            result = self._check_response(resp)
            return {
                "quote_id": qid,
                "deleted": True,
                "response": result,
            }

    async def async_get_invoice_mail_data(
        self, invoice_id: int, template_id: int | None = None
    ) -> dict[str, Any]:
        """Async version of get_invoice_mail_data."""
        if template_id is not None:
            url = f"{self.base_url}/v1/api/factuur/maildata/{int(template_id)}/{int(invoice_id)}"
        else:
            url = f"{self.base_url}/v1/api/factuur/{int(invoice_id)}/maildata"

        async with self._get_async_client() as client:
            resp = await client.get(url)
            result = self._check_response(resp)
            return result if isinstance(result, dict) else {}

    async def async_send_invoice_email(
        self,
        invoice_id: int,
        recipient_email: str | None = None,
        sender_email: str | None = None,
        sender_name: str | None = None,
        subject: str | None = None,
        body: str | None = None,
        cc_email: str | None = None,
        bcc_email: str | None = None,
        attach_ubl: bool = True,
        email_template_id: int | None = None,
    ) -> dict[str, Any]:
        """Async version of send_invoice_email."""
        mail_data: dict[str, Any] = {}
        if email_template_id is not None or not (recipient_email and subject and body):
            try:
                mail_data = await self.async_get_invoice_mail_data(
                    invoice_id=invoice_id, template_id=email_template_id
                )
            except Exception:
                mail_data = {}

        resolved_recipient = recipient_email
        if not resolved_recipient:
            resolved_recipient = mail_data.get("emailAan")
            if not resolved_recipient and isinstance(mail_data.get("to"), list):
                emails = [
                    str(t["email"])
                    for t in mail_data["to"]
                    if isinstance(t, dict) and t.get("email")
                ]
                if emails:
                    resolved_recipient = ", ".join(emails)

        if not resolved_recipient:
            raise ValueError(
                f"No recipient email address found for invoice {invoice_id}. "
                "Specify recipient_email explicitly."
            )

        resolved_subject = (
            subject or mail_data.get("subject") or f"Factuur {invoice_id}"
        )
        resolved_body = body or mail_data.get("body") or ""
        resolved_from_email = (
            sender_email or mail_data.get("emailVan") or mail_data.get("vanEmail") or ""
        )
        resolved_from_name = (
            sender_name or mail_data.get("naam") or mail_data.get("vanNaam") or ""
        )
        resolved_cc = cc_email or mail_data.get("ccEmail") or mail_data.get("cc") or ""
        resolved_bcc = (
            bcc_email or mail_data.get("bccEmail") or mail_data.get("bcc") or ""
        )

        payload: dict[str, Any] = {
            "factuurId": int(invoice_id),
            "aanEmail": str(resolved_recipient),
            "vanEmail": str(resolved_from_email),
            "vanNaam": str(resolved_from_name),
            "ccEmail": str(resolved_cc),
            "bccEmail": str(resolved_bcc),
            "subject": str(resolved_subject),
            "body": str(resolved_body),
            "factuurUbl": bool(attach_ubl),
            "rememberMessage": False,
            "useEmailSjabloon": False,
            "bijlagen": [],
        }

        url = f"{self.base_url}/v1/api/factuur/mail"
        async with self._get_async_client() as client:
            resp = await client.post(url, json=payload)
            result = self._check_response(resp)

        if isinstance(result, dict):
            error_count = result.get("errorCount", 0)
            error_msg = result.get("errorMessage")
            if (error_count and error_count > 0) or error_msg:
                raise WebSessionError(
                    f"Failed to send invoice email for invoice {invoice_id}: {error_msg or 'errorCount > 0'}"
                )

        return {
            "success": True,
            "invoice_id": int(invoice_id),
            "recipient_email": str(resolved_recipient),
            "from_email": str(resolved_from_email),
            "from_name": str(resolved_from_name),
            "email_template_id": email_template_id,
            "subject": str(resolved_subject),
            "body": str(resolved_body),
            "attach_ubl": bool(attach_ubl),
            "response": result,
        }
