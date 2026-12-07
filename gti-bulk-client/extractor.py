"""Builds the output record for each indicator using the fields defined in IOC_IP_Investigation.py.

Common GTI/VirusTotal fields apply to hash, domain, IP and URL indicators.
AbuseIPDB fields are filled for IP addresses only.
"""

from __future__ import annotations

import csv
import io
from datetime import datetime, timezone
from typing import Any

from abuseipdb import ABUSEIPDB_COLUMNS
from ioc_parser import ParsedIndicator

GTI_COLUMNS = [
    "TI G_verdict",
    "TI G_score",
    "Virustotal | detections",
    "Virustotal | as_owner",
    "Virustotal | country",
    "Virustotal | Certificate",
    "Virustotal | tags",
    "Virustotal | VT link",
    "TI ICDC | Last_seen",
    "TI ICDC | Associated_Actors",
    "TI ICDC | Associated_Malware",
]

CSV_COLUMNS = (
    ["Indicator", "Indicator Type", "Status"]
    + GTI_COLUMNS
    + ABUSEIPDB_COLUMNS
    + ["Associated Threat Actor"]
)


def get_nested(d: Any, path: list[str], default: Any = None) -> Any:
    cur = d
    for key in path:
        if not isinstance(cur, dict):
            return default
        cur = cur.get(key)
        if cur is None:
            return default
    return cur


def _iso(value: Any) -> str:
    if value in (None, ""):
        return ""
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(value, tz=timezone.utc).isoformat()
        except (ValueError, OSError):
            return str(value)
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).isoformat()
    except ValueError:
        return str(value)


def vt_gui_link(parsed: ParsedIndicator, obj_id: str | None = None) -> str:
    t, v = parsed.indicator_type, parsed.indicator
    if t == "hash":
        return f"https://www.virustotal.com/gui/file/{obj_id or v}"
    if t == "domain":
        return f"https://www.virustotal.com/gui/domain/{v}"
    if t == "ip":
        return f"https://www.virustotal.com/gui/ip-address/{v}"
    if t == "url":
        return f"https://www.virustotal.com/gui/url/{obj_id}" if obj_id else f"https://www.virustotal.com/gui/search/{v}"
    return ""


def _association_names(report: dict[str, Any], collection_type: str) -> list[str]:
    rel = get_nested(report, ["relationships", "associations"], default=[])
    items = rel.get("data", []) if isinstance(rel, dict) else rel
    names = []
    for it in items or []:
        if not isinstance(it, dict):
            continue
        attrs = it.get("attributes") or {}
        if attrs.get("collection_type") == collection_type and attrs.get("name"):
            names.append(attrs["name"])
    return names


def _names(items: Any) -> list[str]:
    out: list[str] = []
    for it in items or []:
        if isinstance(it, dict):
            n = it.get("name") or get_nested(it, ["attributes", "name"])
            if n and n not in out:
                out.append(n)
    return out


def _extract_gti_verdict(attrs: dict[str, Any]) -> str:
    """Extracts Google TI Verdict (e.g. 'Malicious', 'Suspicious', 'Undetected', 'Benign')."""
    raw = get_nested(attrs, ["gti_assessment", "verdict"])
    val = raw.get("value") if isinstance(raw, dict) else raw
    if not val:
        return ""
    cleaned = str(val).strip()
    if cleaned.upper().startswith("VERDICT_"):
        cleaned = cleaned[len("VERDICT_"):]
    return cleaned.replace("_", " ").title()


def _extract_gti_score(attrs: dict[str, Any]) -> Any:
    """Extracts GTI Score from gti_assessment.threat_score (numeric value only, e.g. 60)."""
    raw = get_nested(attrs, ["gti_assessment", "threat_score"])
    val = raw.get("value") if isinstance(raw, dict) else raw
    if val in (None, ""):
        val = get_nested(attrs, ["gti_assessment", "contributing_factors", "gti_confidence_score"])
    if val in (None, ""):
        return ""
    if isinstance(val, str) and "/" in val:
        return val.split("/", 1)[0].strip()
    return val


def verdict_group(gti_verdict: str, detections: Any) -> str:
    """Bucket used for KPI cards / filtering: MALICIOUS, SUSPICIOUS, CLEAN, UNKNOWN."""
    v = (gti_verdict or "").upper()
    if "MALICIOUS" in v:
        return "MALICIOUS"
    if "SUSPICIOUS" in v:
        return "SUSPICIOUS"
    if "HARMLESS" in v or "UNDETECTED" in v or "BENIGN" in v:
        return "CLEAN"
    try:
        d = int(detections)
    except (TypeError, ValueError):
        return "UNKNOWN"
    if d >= 3:
        return "MALICIOUS"
    if d >= 1:
        return "SUSPICIOUS"
    return "CLEAN"


def empty_record(parsed: ParsedIndicator) -> dict[str, Any]:
    rec: dict[str, Any] = {c: "" for c in CSV_COLUMNS}
    rec.update({
        "Indicator": parsed.indicator or parsed.raw_input,
        "Indicator Type": parsed.subtype if parsed.indicator_type != "unknown" else "Unknown",
        "type": parsed.indicator_type,
        "mcp_tool": parsed.mcp_tool,
        "verdict": "UNKNOWN",
        "Virustotal | VT link": vt_gui_link(parsed),
        "raw_data": None,
        "elapsed_ms": 0,
    })
    if parsed.indicator_type == "ip":
        rec["AbuseIPDB | abuseipdb link"] = f"https://www.abuseipdb.com/check/{parsed.indicator}"
    return rec


def build_record(
    parsed: ParsedIndicator,
    report: Any,
    related_actors: list[Any] | None = None,
    related_malware: list[Any] | None = None,
    actor_aliases: list[str] | None = None,
    abuse: dict[str, Any] | None = None,
    elapsed_ms: int = 0,
) -> dict[str, Any]:
    """Maps a GTI MCP report (+ optional AbuseIPDB data) into the output columns."""
    rec = empty_record(parsed)
    rec["elapsed_ms"] = elapsed_ms
    rec["raw_data"] = {"gti_report": report, "abuseipdb": abuse} if abuse is not None else report

    if not parsed.valid:
        rec["Status"] = parsed.error or "Invalid input"
        rec["verdict"] = "INVALID"
        return rec

    if abuse:
        for c in ABUSEIPDB_COLUMNS:
            if c in abuse:
                rec[c] = abuse[c]

    if not isinstance(report, dict) or ("error" in report and "attributes" not in report):
        err = report.get("error", "") if isinstance(report, dict) else str(report or "No response")
        not_found = "NotFound" in str(err) or "not found" in str(err).lower()
        rec["Status"] = "Not found in GTI" if not_found else f"Error: {err}"
        rec["verdict"] = "NOT_FOUND" if not_found else "ERROR"
        if abuse and abuse.get("_abuseipdb_error"):
            rec["Status"] += f" | {abuse['_abuseipdb_error']}"
        return rec

    attrs = report.get("attributes") or {}

    gti_verdict = _extract_gti_verdict(attrs)
    gti_score = _extract_gti_score(attrs)

    detections = get_nested(attrs, ["last_analysis_stats", "malicious"])
    tags = attrs.get("tags") or []

    actors = _names(attrs.get("mandiant_threat_actors"))
    if not actors:
        actors = _names(related_actors) or _association_names(report, "threat-actor")
    malware = _names(attrs.get("mandiant_malware_families"))
    if not malware:
        malware = _names(related_malware) or _association_names(report, "malware-family")

    rec.update({
        "Status": "Found",
        "TI G_verdict": gti_verdict,
        "TI G_score": gti_score,
        "Virustotal | detections": detections if detections is not None else "",
        "Virustotal | as_owner": attrs.get("as_owner", ""),
        "Virustotal | country": attrs.get("country", ""),
        "Virustotal | Certificate": get_nested(attrs, ["last_https_certificate", "subject", "CN"], ""),
        "Virustotal | tags": "; ".join(str(t) for t in tags) if isinstance(tags, list) else "",
        "Virustotal | VT link": vt_gui_link(parsed, report.get("id")),
        "TI ICDC | Last_seen": _iso(attrs.get("last_seen_itw_date")),
        "TI ICDC | Associated_Actors": ", ".join(actors),
        "TI ICDC | Associated_Malware": ", ".join(malware),
        "Associated Threat Actor": ", ".join(sorted(set(actor_aliases or []))),
        "verdict": verdict_group(gti_verdict, detections),
    })
    if abuse and abuse.get("_abuseipdb_error"):
        rec["Status"] = f"Found | {abuse['_abuseipdb_error']}"
    return rec


def export_records_to_csv(records: list[dict[str, Any]]) -> str:
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=CSV_COLUMNS, extrasaction="ignore")
    writer.writeheader()
    for r in records:
        writer.writerow({c: r.get(c, "") for c in CSV_COLUMNS})
    return out.getvalue()
