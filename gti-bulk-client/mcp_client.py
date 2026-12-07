"""MCP Client for Google Threat Intelligence (GTI) Bulk Searching.

Connects to the GTI MCP Server (`mcp-security/server/gti/gti_mcp/server.py`)
using the Model Context Protocol (`mcp` SDK) over stdio or in-memory session,
and executes bulk lookups for hashes, domains, IPs, URLs, and CVEs.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import sys
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator, Callable

import mcp.types as mcp_types
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

import aiohttp
from dotenv import dotenv_values, load_dotenv

from abuseipdb import AbuseIPDBClient
from extractor import build_record
from ioc_parser import ParsedIndicator

logger = logging.getLogger(__name__)

# MCP tool + argument name for each supported indicator type
REPORT_TOOLS = {
    "hash": ("get_file_report", "hash"),
    "domain": ("get_domain_report", "domain"),
    "ip": ("get_ip_address_report", "ip_address"),
    "url": ("get_url_report", "url"),
}
RELATION_TOOLS = {
    "hash": ("get_entities_related_to_a_file", "hash"),
    "domain": ("get_entities_related_to_a_domain", "domain"),
    "ip": ("get_entities_related_to_an_ip_address", "ip_address"),
    "url": ("get_entities_related_to_an_url", "url"),
}
ALIAS_VENDORS = ["Microsoft", "Recorded Future", "CrowdStrike"]

# Path to the GTI MCP server package directory (`mcp-security/server/gti`)
CLIENT_DIR = Path(__file__).resolve().parent
WORKSPACE_ROOT = CLIENT_DIR.parent
GTI_SERVER_ROOT = WORKSPACE_ROOT / "mcp-security" / "server" / "gti"

ENV_CANDIDATE_PATHS = [
    CLIENT_DIR / ".env",
    WORKSPACE_ROOT / ".env",
    GTI_SERVER_ROOT / ".env",
]

# Load all .env files once at import so other keys (e.g. ABUSEIPDB_APIKEY_1) are available
for _p in ENV_CANDIDATE_PATHS:
    if _p.is_file():
        load_dotenv(dotenv_path=_p, override=False)


def resolve_vt_api_key(explicit_key: str | None = None) -> tuple[str, str | None]:
    """Resolves the GTI / VirusTotal API key from explicit input, .env files, or environment.

    Supports `VT_APIKEY`, `GTI_APIKEY`, or `APIKEY` in `.env` files.
    Returns `(api_key, source_description)`.
    """
    if explicit_key and explicit_key.strip():
        return explicit_key.strip(), "ui_input"

    for env_path in ENV_CANDIDATE_PATHS:
        if env_path.is_file():
            load_dotenv(dotenv_path=env_path, override=False)
            values = dotenv_values(env_path)
            for key_name in ("VT_APIKEY", "GTI_APIKEY", "APIKEY"):
                val = values.get(key_name)
                if val and val.strip() and val.strip() != "your-vt-api-key-here":
                    os.environ["VT_APIKEY"] = val.strip()
                    return val.strip(), str(env_path)

    for key_name in ("VT_APIKEY", "GTI_APIKEY", "APIKEY"):
        env_val = os.getenv(key_name, "").strip()
        if env_val and env_val != "your-vt-api-key-here":
            os.environ["VT_APIKEY"] = env_val
            return env_val, f"env:{key_name}"

    return "", None


class GTIBulkMCPClient:
    """Client for executing bulk indicator searches against the GTI MCP Server."""

    def __init__(
        self,
        vt_api_key: str | None = None,
        abuseipdb_api_keys: list[str] | None = None,
        max_concurrency: int = 5,
        transport: str = "stdio",
        server_root: Path = GTI_SERVER_ROOT,
    ) -> None:
        resolved_key, self.api_key_source = resolve_vt_api_key(vt_api_key)
        self.vt_api_key = resolved_key
        cleaned_abuse_keys = [k.strip() for k in (abuseipdb_api_keys or []) if k and k.strip()]
        self.abuseipdb_api_keys = cleaned_abuse_keys or None
        self.max_concurrency = max(1, min(max_concurrency, 25))
        self.transport = transport
        self.server_root = server_root
        self._alias_cache: dict[str, asyncio.Future] = {}
        self.abuse = AbuseIPDBClient(keys=self.abuseipdb_api_keys)
    def _build_env(self) -> dict[str, str]:
        """Builds the environment dictionary for the GTI MCP server subprocess."""
        env = os.environ.copy()
        if self.vt_api_key:
            env["VT_APIKEY"] = self.vt_api_key
        existing_py_path = env.get("PYTHONPATH", "")
        server_path_str = str(self.server_root)
        env["PYTHONPATH"] = (
            f"{server_path_str}{os.pathsep}{existing_py_path}"
            if existing_py_path
            else server_path_str
        )
        return env

    @asynccontextmanager
    async def connect(self) -> AsyncIterator[ClientSession]:
        """Opens an MCP ClientSession connected to the GTI MCP Server."""
        if self.transport == "memory":
            # In-memory transport (useful for unit tests with mocked vt_client)
            if str(self.server_root) not in sys.path:
                sys.path.insert(0, str(self.server_root))
            if self.vt_api_key:
                os.environ["VT_APIKEY"] = self.vt_api_key
            from gti_mcp.server import server as gti_fastmcp_server
            from mcp.shared.memory import create_connected_server_and_client_session

            async with create_connected_server_and_client_session(
                gti_fastmcp_server._mcp_server
            ) as session:
                yield session
        else:
            # Standard MCP stdio transport spawning `gti_mcp.server`
            server_params = StdioServerParameters(
                command=sys.executable,
                args=["-m", "gti_mcp.server"],
                env=self._build_env(),
                cwd=str(self.server_root),
            )
            async with stdio_client(server_params) as (read_stream, write_stream):
                async with ClientSession(read_stream, write_stream) as session:
                    await session.initialize()
                    yield session

    async def list_server_tools(self) -> list[dict[str, Any]]:
        """Connects to the GTI MCP server and lists available MCP tools."""
        async with self.connect() as session:
            result = await session.list_tools()
            return [
                {
                    "name": t.name,
                    "description": (t.description or "").strip().splitlines()[0]
                    if t.description
                    else "",
                    "inputSchema": t.inputSchema,
                }
                for t in result.tools
            ]

    @staticmethod
    def _parse_tool_result(
        result: mcp_types.CallToolResult, expect_list: bool = False
    ) -> Any:
        """Parses MCP CallToolResult content blocks into Python objects."""
        if result.isError:
            err_texts = [
                c.text for c in result.content if isinstance(c, mcp_types.TextContent)
            ]
            return {"error": "\n".join(err_texts) or "MCP Tool execution error"}

        if not result.content:
            return [] if expect_list else None

        parsed_items: list[Any] = []
        for block in result.content:
            if isinstance(block, mcp_types.TextContent):
                text = block.text.strip()
                if not text:
                    continue
                try:
                    parsed_items.append(json.loads(text))
                except json.JSONDecodeError:
                    parsed_items.append({"raw_text": text})

        if expect_list:
            # FastMCP serializes each element of a returned list as a separate TextContent
            # or a single list depending on version
            if len(parsed_items) == 1 and isinstance(parsed_items[0], list):
                return parsed_items[0]
            return parsed_items

        if len(parsed_items) == 1:
            return parsed_items[0]
        return parsed_items

    async def _call(self, session: ClientSession, tool: str, args: dict[str, Any],
                    expect_list: bool = False) -> Any:
        res = await session.call_tool(tool, arguments=args)
        return self._parse_tool_result(res, expect_list=expect_list)

    async def _related(self, session: ClientSession, parsed: ParsedIndicator,
                       relationship: str) -> list[Any]:
        tool, arg = RELATION_TOOLS[parsed.indicator_type]
        try:
            data = await self._call(
                session, tool,
                {arg: parsed.indicator, "relationship_name": relationship,
                 "descriptors_only": False, "limit": 10},
                expect_list=True,
            )
            return [d for d in data if isinstance(d, dict) and "error" not in d]
        except Exception:
            logger.exception("Relationship %s failed for %s", relationship, parsed.indicator)
            return []

    async def _actor_aliases(self, session: ClientSession, actor: str) -> list[str]:
        """Vendor aliases (Microsoft / Recorded Future / CrowdStrike) for a threat actor, cached."""
        key = actor.strip().lower()
        if key not in self._alias_cache:
            async def _lookup() -> list[str]:
                try:
                    results = await self._call(
                        session, "search_threat_actors", {"query": actor, "limit": 5},
                        expect_list=True,
                    )
                except Exception:
                    return []
                results = [r for r in results if isinstance(r, dict) and "attributes" in r]
                if not results:
                    return []
                match = next(
                    (r for r in results
                     if str(r["attributes"].get("name", "")).lower() == key),
                    results[0],
                )
                alt = match["attributes"].get("alt_names") or []
                return [a for a in alt
                        if any(v.lower() in str(a).lower() for v in ALIAS_VENDORS)]
            self._alias_cache[key] = asyncio.ensure_future(_lookup())
        return await self._alias_cache[key]

    async def query_single_indicator(
        self,
        session: ClientSession,
        parsed: ParsedIndicator,
        semaphore: asyncio.Semaphore,
        http: aiohttp.ClientSession | None = None,
    ) -> dict[str, Any]:
        """GTI report via MCP (+ relationship / alias fallbacks) and AbuseIPDB for IPs."""
        if not parsed.valid or parsed.indicator_type not in REPORT_TOOLS:
            return build_record(parsed, None)

        start = time.perf_counter()
        async with semaphore:
            try:
                abuse_task = None
                if parsed.indicator_type == "ip" and http is not None:
                    abuse_task = asyncio.ensure_future(self.abuse.check_ip(http, parsed.indicator))

                tool, arg = REPORT_TOOLS[parsed.indicator_type]
                report = await self._call(session, tool, {arg: parsed.indicator})

                related_actors: list[Any] = []
                related_malware: list[Any] = []
                aliases: list[str] = []
                if isinstance(report, dict) and "attributes" in report:
                    attrs = report["attributes"]
                    if not attrs.get("mandiant_threat_actors"):
                        related_actors = await self._related(session, parsed, "related_threat_actors")
                    if not attrs.get("mandiant_malware_families"):
                        related_malware = await self._related(session, parsed, "malware_families")

                    actor_names = [a.get("name") for a in (attrs.get("mandiant_threat_actors") or [])
                                   if isinstance(a, dict) and a.get("name")]
                    if not actor_names:
                        actor_names = [get_name(a) for a in related_actors if get_name(a)]
                    for name in dict.fromkeys(actor_names):
                        aliases.extend(await self._actor_aliases(session, name))

                abuse = await abuse_task if abuse_task else None
                elapsed = int((time.perf_counter() - start) * 1000)
                return build_record(parsed, report, related_actors, related_malware,
                                    aliases, abuse, elapsed)
            except Exception as exc:
                logger.exception("Error querying %s", parsed.indicator)
                return build_record(parsed, {"error": f"MCP Client Exception: {exc}"},
                                    elapsed_ms=int((time.perf_counter() - start) * 1000))

    async def bulk_search(
        self,
        indicators: list[ParsedIndicator],
        progress_callback: Callable[[int, int, dict[str, Any]], Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Bulk search over one MCP session, preserving input order."""
        if not indicators:
            return []

        if any(i.valid for i in indicators) and not self.vt_api_key:
            msg = {"error": "Missing VT_APIKEY. Set it in .env or enter it in the UI."}
            return [build_record(i, msg if i.valid else None) for i in indicators]

        self._alias_cache = {}
        self.abuse = AbuseIPDBClient(keys=self.abuseipdb_api_keys)
        semaphore = asyncio.Semaphore(self.max_concurrency)
        results: list[dict[str, Any] | None] = [None] * len(indicators)
        done = 0
        total = len(indicators)

        async with aiohttp.ClientSession(trust_env=True) as http, self.connect() as session:
            async def _worker(idx: int, item: ParsedIndicator) -> None:
                nonlocal done
                rec = await self.query_single_indicator(session, item, semaphore, http)
                results[idx] = rec
                done += 1
                if progress_callback:
                    maybe = progress_callback(done, total, rec)
                    if asyncio.iscoroutine(maybe):
                        await maybe

            async with asyncio.TaskGroup() as tg:
                for i, ind in enumerate(indicators):
                    tg.create_task(_worker(i, ind))

        return [r for r in results if r is not None]


def get_name(item: Any) -> str:
    if not isinstance(item, dict):
        return ""
    return item.get("name") or (item.get("attributes") or {}).get("name") or ""
