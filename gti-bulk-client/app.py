"""FastAPI Web UI & API server for the Google Threat Intelligence (GTI) Bulk Search MCP Client."""

from __future__ import annotations

import asyncio
import hmac
import json
import os
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from abuseipdb import load_abuseipdb_keys
from extractor import CSV_COLUMNS, export_records_to_csv
from ioc_parser import (
    ParsedIndicator,
    classify_indicator,
    parse_bulk_text,
    parse_csv_content,
)
from mcp_client import GTI_SERVER_ROOT, GTIBulkMCPClient, resolve_vt_api_key

APP_DIR = Path(__file__).resolve().parent
STATIC_DIR = APP_DIR / "static"

app = FastAPI(
    title="GTI Bulk Search MCP Client",
    description="Bulk threat intelligence lookup client for Hashes, Domains, IPs, and URLs powered by the Google Threat Intelligence MCP Server.",
    version="1.0.0",
)

# CORS configuration for split hosting (e.g. GitHub Pages frontend -> Render / Cloud Run backend)
_raw_origins = os.getenv("ALLOWED_ORIGINS", "*").strip()
_allowed_origins = [o.strip() for o in _raw_origins.split(",") if o.strip()] or ["*"]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_allowed_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
    expose_headers=["Content-Disposition", "X-CSV-Columns"],
)


def verify_access_token(x_access_token: str | None = Header(default=None)) -> None:
    """Optional access token check when APP_ACCESS_TOKEN is configured on the server."""
    expected = os.getenv("APP_ACCESS_TOKEN", "").strip()
    if not expected:
        return
    if not x_access_token or not hmac.compare_digest(x_access_token.strip(), expected):
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing access token. Enter the server access token in the API Keys menu.",
        )


if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


class ParseTextRequest(BaseModel):
    text: str = Field(default="", description="Raw text containing indicators")
    csv_content: str | None = Field(default=None, description="Optional raw CSV file content")
    column_name: str | None = Field(default=None, description="Optional CSV column name")
    deduplicate: bool = Field(default=True, description="Remove duplicate indicators")


class BulkSearchRequest(BaseModel):
    text: str = Field(default="", description="Raw text containing indicators")
    csv_content: str | None = Field(default=None, description="Optional raw CSV content")
    indicators: list[str] | None = Field(
        default=None, description="Optional explicit list of indicator strings"
    )
    deduplicate: bool = Field(default=True, description="Deduplicate indicators before querying")
    vt_api_key: str | None = Field(
        default=None, description="Optional VT_APIKEY override for this session"
    )
    abuseipdb_api_key_1: str | None = Field(
        default=None, description="Optional AbuseIPDB primary API key override"
    )
    abuseipdb_api_key_2: str | None = Field(
        default=None, description="Optional AbuseIPDB failover API key override"
    )
    max_concurrency: int = Field(
        default=5, ge=1, le=20, description="Max concurrent MCP tool requests"
    )


class ExportCSVRequest(BaseModel):
    records: list[dict[str, Any]]


def _summarize_parsed(items: list[ParsedIndicator]) -> dict[str, Any]:
    """Computes summary counts by indicator type."""
    counts = {
        "total": len(items),
        "valid": sum(1 for i in items if i.valid),
        "invalid": sum(1 for i in items if not i.valid),
        "hash": sum(1 for i in items if i.indicator_type == "hash"),
        "domain": sum(1 for i in items if i.indicator_type == "domain"),
        "ip": sum(1 for i in items if i.indicator_type == "ip"),
        "url": sum(1 for i in items if i.indicator_type == "url"),
        "cve": sum(1 for i in items if i.indicator_type == "cve"),
        "unknown": sum(1 for i in items if i.indicator_type == "unknown"),
    }
    return {
        "counts": counts,
        "indicators": [i.to_dict() for i in items],
    }


def _resolve_indicators_from_request(req: BulkSearchRequest) -> list[ParsedIndicator]:
    """Extracts and classifies indicators from a BulkSearchRequest."""
    combined: list[ParsedIndicator] = []
    seen: set[tuple[str, str]] = set()

    def _add_items(items: list[ParsedIndicator]) -> None:
        for item in items:
            key = (item.indicator_type, item.indicator.lower())
            if req.deduplicate and key in seen:
                continue
            seen.add(key)
            combined.append(item)

    if req.indicators:
        _add_items([classify_indicator(x) for x in req.indicators if x and x.strip()])
    if req.text and req.text.strip():
        _add_items(parse_bulk_text(req.text, deduplicate=req.deduplicate))
    if req.csv_content and req.csv_content.strip():
        _add_items(parse_csv_content(req.csv_content, deduplicate=req.deduplicate))

    return combined


@app.get("/", response_class=HTMLResponse)
async def index() -> Response:
    """Serves the main Web UI dashboard."""
    index_file = STATIC_DIR / "index.html"
    if not index_file.exists():
        raise HTTPException(status_code=404, detail="Frontend UI index.html not found.")
    return FileResponse(str(index_file), headers={"Cache-Control": "no-store"})


@app.get("/api/status")
async def mcp_status() -> dict[str, Any]:
    """Checks MCP server availability, available tools, and environment/.env API key status."""
    resolved_key, key_source = resolve_vt_api_key()
    has_env_key = bool(resolved_key)
    server_exists = (GTI_SERVER_ROOT / "gti_mcp" / "server.py").exists()
    tools: list[dict[str, Any]] = []
    error: str | None = None

    if server_exists:
        try:
            client = GTIBulkMCPClient(transport="stdio")
            tools = await client.list_server_tools()
        except Exception as exc:
            error = str(exc)

    abuse_keys = load_abuseipdb_keys()
    return {
        "server_available": server_exists and error is None,
        "server_path": str(GTI_SERVER_ROOT / "gti_mcp" / "server.py"),
        "has_env_vt_apikey": has_env_key,
        "api_key_source": key_source,
        "has_abuseipdb_key": bool(abuse_keys),
        "abuseipdb_key_count": len(abuse_keys),
        "has_abuseipdb_key_1": bool(os.getenv("ABUSEIPDB_APIKEY_1", "").strip() and not os.getenv("ABUSEIPDB_APIKEY_1", "").strip().startswith("your-")),
        "has_abuseipdb_key_2": bool(os.getenv("ABUSEIPDB_APIKEY_2", "").strip() and not os.getenv("ABUSEIPDB_APIKEY_2", "").strip().startswith("your-")),
        "requires_access_token": bool(os.getenv("APP_ACCESS_TOKEN", "").strip()),
        "mcp_tools_count": len(tools),
        "mcp_tools": tools,
        "bulk_mapped_tools": {
            "hash": "get_file_report",
            "domain": "get_domain_report",
            "ip": "get_ip_address_report + AbuseIPDB",
            "url": "get_url_report",
        },
        "csv_columns": CSV_COLUMNS,
        "error": error,
    }


@app.post("/api/parse", dependencies=[Depends(verify_access_token)])
async def parse_indicators_endpoint(req: ParseTextRequest) -> dict[str, Any]:
    """Auto-detects indicator types from raw text and/or CSV content."""
    combined: list[ParsedIndicator] = []
    seen: set[tuple[str, str]] = set()

    if req.text and req.text.strip():
        for item in parse_bulk_text(req.text, deduplicate=req.deduplicate):
            key = (item.indicator_type, item.indicator.lower())
            if req.deduplicate and key in seen:
                continue
            seen.add(key)
            combined.append(item)

    if req.csv_content and req.csv_content.strip():
        for item in parse_csv_content(
            req.csv_content, deduplicate=req.deduplicate, column_name=req.column_name
        ):
            key = (item.indicator_type, item.indicator.lower())
            if req.deduplicate and key in seen:
                continue
            seen.add(key)
            combined.append(item)

    return _summarize_parsed(combined)


@app.post("/api/upload-csv", dependencies=[Depends(verify_access_token)])
async def upload_csv_endpoint(
    file: UploadFile = File(...),
    deduplicate: bool = Form(True),
    column_name: str | None = Form(None),
) -> dict[str, Any]:
    """Parses an uploaded CSV or text file and auto-detects all indicators."""
    content = await file.read()
    filename = (file.filename or "").lower()
    if filename.endswith(".txt"):
        text = content.decode("utf-8-sig", errors="replace")
        parsed = parse_bulk_text(text, deduplicate=deduplicate)
    else:
        parsed = parse_csv_content(
            content, deduplicate=deduplicate, column_name=column_name
        )
    summary = _summarize_parsed(parsed)
    summary["filename"] = file.filename
    return summary


@app.post("/api/search", dependencies=[Depends(verify_access_token)])
async def search_bulk_endpoint(req: BulkSearchRequest) -> dict[str, Any]:
    """Executes a bulk MCP search and returns all results as JSON + CSV text."""
    indicators = _resolve_indicators_from_request(req)
    if not indicators:
        raise HTTPException(
            status_code=400, detail="No indicators provided for bulk search."
        )

    abuse_override = [k for k in (req.abuseipdb_api_key_1, req.abuseipdb_api_key_2) if k and k.strip()] or None
    client = GTIBulkMCPClient(
        vt_api_key=req.vt_api_key,
        abuseipdb_api_keys=abuse_override,
        max_concurrency=req.max_concurrency,
    )
    records = await client.bulk_search(indicators)
    csv_text = export_records_to_csv(records)

    verdict_counts: dict[str, int] = {}
    for r in records:
        v = r.get("verdict", "UNKNOWN")
        verdict_counts[v] = verdict_counts.get(v, 0) + 1

    return {
        "total": len(records),
        "verdict_counts": verdict_counts,
        "records": records,
        "csv": csv_text,
    }


@app.post("/api/search/stream", dependencies=[Depends(verify_access_token)])
async def search_bulk_stream_endpoint(req: BulkSearchRequest) -> StreamingResponse:
    """Streams bulk search progress and individual indicator results as NDJSON."""
    indicators = _resolve_indicators_from_request(req)
    if not indicators:
        raise HTTPException(
            status_code=400, detail="No indicators provided for bulk search."
        )

    queue: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()

    async def _progress_cb(completed: int, total: int, record: dict[str, Any]) -> None:
        await queue.put(
            {
                "event": "result",
                "completed": completed,
                "total": total,
                "record": record,
            }
        )

    async def _runner() -> None:
        try:
            abuse_override = [k for k in (req.abuseipdb_api_key_1, req.abuseipdb_api_key_2) if k and k.strip()] or None
            client = GTIBulkMCPClient(
                vt_api_key=req.vt_api_key,
                abuseipdb_api_keys=abuse_override,
                max_concurrency=req.max_concurrency,
            )
            records = await client.bulk_search(
                indicators, progress_callback=_progress_cb
            )
            csv_text = export_records_to_csv(records)
            await queue.put(
                {
                    "event": "complete",
                    "total": len(records),
                    "records": records,
                    "csv": csv_text,
                }
            )
        except Exception as exc:
            await queue.put({"event": "error", "message": str(exc)})
        finally:
            await queue.put(None)

    async def _event_generator():
        task = asyncio.create_task(_runner())
        try:
            yield json.dumps(
                {
                    "event": "start",
                    "total": len(indicators),
                    "parsed": _summarize_parsed(indicators)["counts"],
                }
            ) + "\n"
            while True:
                item = await queue.get()
                if item is None:
                    break
                yield json.dumps(item) + "\n"
        finally:
            if not task.done():
                task.cancel()

    return StreamingResponse(
        _event_generator(),
        media_type="application/x-ndjson",
    )


@app.post("/api/export-csv", dependencies=[Depends(verify_access_token)])
async def export_csv_endpoint(req: ExportCSVRequest) -> Response:
    """Generates a downloadable structured CSV file from search records."""
    csv_data = export_records_to_csv(req.records)
    return Response(
        content=csv_data,
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="gti_bulk_search_results.csv"',
            "X-CSV-Columns": ",".join(CSV_COLUMNS),
            "Cache-Control": "no-store",
        },
    )


if __name__ == "__main__":
    import uvicorn

    host = os.getenv("HOST", "0.0.0.0")
    port = int(os.getenv("PORT", "8080"))
    uvicorn.run("app:app", host=host, port=port, reload=False)
