#!/usr/bin/env python3
"""Refresh Ionity's global compliance library.

Hashes each tracked URL, refreshes the local snapshot, and flags content
changes or snapshots older than the manifest cadence (14 days).

This script never sends email and never calls a webhook. It only requests
the tracked source URLs and each host's robots.txt.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import sys
import time
from datetime import datetime, timezone
from email.message import Message
from html.parser import HTMLParser
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse, urlunparse
from urllib.request import Request, urlopen
from urllib.robotparser import RobotFileParser

ROOT = Path(__file__).resolve().parent
SOURCES_PATH = ROOT / "sources.json"
MANIFEST_PATH = ROOT / "sally-ml-feed-manifest.json"
STATE_PATH = ROOT / "sync-state.json"
LOG_PATH = ROOT / "scrape-log.json"
INDEX_PATH = ROOT / "INDEX.md"
RAG_JSON_PATH = ROOT / "rag" / "chunks.json"
RAG_MD_PATH = ROOT / "rag" / "chunks.md"
SNAPSHOT_DIR = ROOT / "snapshots"
ZIP_PATH = ROOT.parent / "compliance-library.zip"
STORE_ZIP = Path("/cursor/stores/self/docs/compliance-library.zip")

USER_AGENT = "IonitySallyComplianceSync/1.0 (+https://ionity.co.za/compliance-global)"
TIMEOUT_SECONDS = 20
MAX_BODY_BYTES = 1_500_000
MAX_EXTRACT_CHARS = 80_000
REQUEST_GAP_SECONDS = 1.2
CADENCE_DAYS = 14

REQUIRED_URLS = {
    "whitecase-ai-watch": "https://www.whitecase.com/insight-our-thinking/ai-watch-global-regulatory-tracker",
    "bakermckenzie-ai": "https://www.bakermckenzie.com/en/insights/ai-governance-tracker",
    "ungm-wipo": "https://www.ungm.org/public/notice?organization=wipo&type=IndividualConsultant",
    "iapp-global-ai-legislation": "https://iapp.org/resources/article/global-ai-legislation-tracker",
    "oecd-ai-overview": "https://oecd.ai/en/dashboards/overview",
    "regulations-ai-tracker": "https://regulations.ai/regulations/tracker",
}


class TextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.title_parts: list[str] = []
        self._skip = 0
        self._in_title = False

    def handle_starttag(self, tag: str, attrs) -> None:
        if tag in {"script", "style", "noscript", "svg", "template"}:
            self._skip += 1
        if tag == "title":
            self._in_title = True

    def handle_endtag(self, tag: str) -> None:
        if tag in {"script", "style", "noscript", "svg", "template"} and self._skip:
            self._skip -= 1
        if tag == "title":
            self._in_title = False
        if tag in {"p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "section"}:
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title_parts.append(data)
        if self._skip:
            return
        text = " ".join(data.split())
        if text:
            self.parts.append(text + " ")

    def text(self) -> str:
        raw = "".join(self.parts)
        lines = [" ".join(line.split()) for line in raw.splitlines()]
        cleaned = "\n".join(line for line in lines if line)
        return cleaned[:MAX_EXTRACT_CHARS]


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def age_days(previous_iso: str | None, now: datetime) -> float | None:
    previous = parse_iso(previous_iso)
    if previous is None:
        return None
    return (now - previous).total_seconds() / 86400


def load_sources() -> list[dict]:
    payload = json.loads(SOURCES_PATH.read_text(encoding="utf-8"))
    sources = payload["sources"]
    ids = [item["id"] for item in sources]
    if len(ids) != len(set(ids)):
        raise SystemExit("Duplicate source id in sources.json")
    by_id = {item["id"]: item["url"] for item in sources}
    for source_id, url in REQUIRED_URLS.items():
        if by_id.get(source_id) != url:
            raise SystemExit(f"Required source {source_id} is missing or its URL changed")
    if not any("eur-lex.europa.eu" in item["url"] and "2024" in item["url"] or "32024R1689" in item["url"] for item in sources):
        raise SystemExit("EUR-Lex AI Act source is missing")
    return sources


def load_state() -> dict:
    if not STATE_PATH.exists():
        return {"sources": {}}
    return json.loads(STATE_PATH.read_text(encoding="utf-8"))


def robots_url(url: str) -> str:
    parts = urlparse(url)
    return urlunparse((parts.scheme, parts.netloc, "/robots.txt", "", "", ""))


def fetch(url: str, limit: int) -> dict:
    request = Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,application/pdf;q=0.9,*/*;q=0.8",
            "Accept-Language": "en",
        },
        method="GET",
    )
    try:
        with urlopen(request, timeout=TIMEOUT_SECONDS) as response:
            status = getattr(response, "status", 200)
            final_url = response.geturl()
            headers = {key.lower(): value for key, value in response.headers.items()}
            body = response.read(limit + 1)
            truncated = len(body) > limit
            if truncated:
                body = body[:limit]
            return {
                "ok": True,
                "status": status,
                "final_url": final_url,
                "headers": headers,
                "body": body,
                "truncated": truncated,
                "error": None,
            }
    except HTTPError as exc:
        body = exc.read(min(limit, 65536))
        headers = {key.lower(): value for key, value in exc.headers.items()} if exc.headers else {}
        return {
            "ok": False,
            "status": exc.code,
            "final_url": exc.geturl(),
            "headers": headers,
            "body": body,
            "truncated": False,
            "error": f"HTTP {exc.code}",
        }
    except URLError as exc:
        return {
            "ok": False,
            "status": None,
            "final_url": url,
            "headers": {},
            "body": b"",
            "truncated": False,
            "error": f"URL error: {exc.reason}",
        }
    except ConnectionError as exc:
        return {
            "ok": False,
            "status": None,
            "final_url": url,
            "headers": {},
            "body": b"",
            "truncated": False,
            "error": f"{type(exc).__name__}: {exc}",
        }
    except TimeoutError:
        return {
            "ok": False,
            "status": None,
            "final_url": url,
            "headers": {},
            "body": b"",
            "truncated": False,
            "error": "timeout",
        }
    except Exception as exc:  # noqa: BLE001 — record and continue with the next source
        return {
            "ok": False,
            "status": None,
            "final_url": url,
            "headers": {},
            "body": b"",
            "truncated": False,
            "error": f"{type(exc).__name__}: {exc}",
        }


def allowed_by_robots(url: str, cache: dict[str, tuple[str, RobotFileParser | None]]) -> tuple[bool, str]:
    host = urlparse(url).netloc.lower()
    if host not in cache:
        robots = robots_url(url)
        result = fetch(robots, 500_000)
        status = result["status"]
        if result["error"] and status is None:
            cache[host] = ("robots-unchecked", None)
        elif status in {404, 410}:
            parser = RobotFileParser()
            parser.parse([])
            cache[host] = ("no-robots-txt", parser)
        elif status and status >= 400:
            cache[host] = (f"robots-http-{status}", None)
        else:
            text = result["body"].decode("utf-8", errors="replace")
            parser = RobotFileParser()
            parser.parse(text.splitlines())
            cache[host] = ("ok", parser)
    reason, parser = cache[host]
    if parser is None:
        return True, reason
    try:
        allowed = parser.can_fetch(USER_AGENT, url)
    except Exception as exc:  # noqa: BLE001
        return True, f"robots-parse-error: {exc}"
    if not allowed:
        return False, "robots-disallow"
    return True, reason


def meta_refresh_target(body: bytes, base_url: str) -> str | None:
    """Follow one same-host meta refresh. Does not execute JavaScript challenges."""
    text = body.decode("utf-8", errors="replace")
    match = re.search(
        r"http-equiv\s*=\s*['\"]refresh['\"][^>]*content\s*=\s*['\"][^'\"]*?url\s*=\s*([^'\"\s>]+)",
        text,
        flags=re.IGNORECASE,
    )
    if not match:
        match = re.search(
            r"content\s*=\s*['\"][^'\"]*?url\s*=\s*([^'\"\s>]+)['\"][^>]*http-equiv\s*=\s*['\"]refresh['\"]",
            text,
            flags=re.IGNORECASE,
        )
    if not match:
        return None
    target = match.group(1).strip()
    if target.startswith("/"):
        parts = urlparse(base_url)
        target = urlunparse((parts.scheme, parts.netloc, target, "", "", ""))
    target_host = urlparse(target).netloc.lower()
    base_host = urlparse(base_url).netloc.lower()
    if target_host and target_host != base_host:
        return None
    if target == base_url:
        return None
    return target


def looks_blocked(status: int | None, body: bytes) -> bool:
    if status in {401, 403, 429, 451, 503}:
        return True
    if status is None or status >= 400:
        return True
    sample = body[:8000].lower()
    markers = (
        b"cf-mitigated",
        b"just a moment",
        b"attention required",
        b"access denied",
        b"request blocked",
        b"/cdn-cgi/challenge-platform/",
        b"awswaf",
        b"token.awswaf.com",
        b"verify that you're not a robot",
        b"vercel security checkpoint",
    )
    return any(marker in sample for marker in markers)


def extension_for(url: str, content_type: str) -> str:
    ctype = content_type.split(";")[0].strip().lower()
    path = urlparse(url).path.lower()
    if "pdf" in ctype or path.endswith(".pdf"):
        return ".pdf"
    if "html" in ctype or "xml" in ctype:
        return ".html"
    if ctype.startswith("text/"):
        return ".txt"
    return ".bin"


def decode_body(body: bytes, content_type: str) -> str:
    charset = "utf-8"
    if content_type:
        message = Message()
        message["content-type"] = content_type
        charset = message.get_content_charset() or "utf-8"
    return body.decode(charset, errors="replace")


def extract_html(text: str) -> tuple[str, str]:
    parser = TextExtractor()
    try:
        parser.feed(text)
        parser.close()
    except Exception:
        return "", ""
    title = " ".join("".join(parser.title_parts).split())
    return title, parser.text()


def snapshot_paths(source_id: str, ext: str) -> tuple[Path, Path, Path]:
    return (
        SNAPSHOT_DIR / f"{source_id}.meta.json",
        SNAPSHOT_DIR / f"{source_id}.body{ext}",
        SNAPSHOT_DIR / f"{source_id}.extract.txt",
    )


def write_snapshot(source: dict, result: dict, flags: list[str], fetched_at: str, robots_note: str) -> dict:
    content_type = result["headers"].get("content-type", "")
    ext = extension_for(result["final_url"] or source["url"], content_type)
    meta_path, body_path, extract_path = snapshot_paths(source["id"], ext)
    for stale in SNAPSHOT_DIR.glob(f"{source['id']}.body.*"):
        if stale != body_path:
            stale.unlink()
    body = result["body"]
    digest = hashlib.sha256(body).hexdigest() if body else None
    body_path.write_bytes(body)
    title = ""
    extract = ""
    blocked = "blocked" in flags or "fetch-failed" in flags
    if body and not blocked and ext in {".html", ".txt"}:
        title, extract = extract_html(decode_body(body, content_type))
    elif body and not blocked and ext == ".pdf":
        extract = (
            "PDF snapshot stored for internal indexing. "
            "The public library index keeps a short summary and the official link only.\n"
        )
    elif blocked:
        extract = (
            f"Snapshot not treated as page content. Status: {result['status']}. "
            f"Error: {result['error'] or 'blocked'}.\n"
        )
    else:
        extract = "No readable text extracted.\n"
    extract_path.write_text(extract, encoding="utf-8")
    meta = {
        "sourceId": source["id"],
        "requestedUrl": source["url"],
        "finalUrl": result["final_url"],
        "httpStatus": result["status"],
        "fetchedAt": fetched_at,
        "contentType": content_type,
        "sha256": digest,
        "bytesStored": len(body),
        "truncated": result["truncated"],
        "robots": robots_note,
        "flags": flags,
        "error": result["error"],
        "pageTitle": title or None,
        "bodyFile": body_path.name,
        "extractFile": extract_path.name,
        "userAgent": USER_AGENT,
    }
    meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    return meta


def write_failure_marker(source: dict, flags: list[str], detail: str, fetched_at: str, robots_note: str) -> dict:
    meta_path = SNAPSHOT_DIR / f"{source['id']}.meta.json"
    extract_path = SNAPSHOT_DIR / f"{source['id']}.extract.txt"
    for stale in SNAPSHOT_DIR.glob(f"{source['id']}.body.*"):
        stale.unlink()
    extract_path.write_text(detail + "\n", encoding="utf-8")
    meta = {
        "sourceId": source["id"],
        "requestedUrl": source["url"],
        "finalUrl": None,
        "httpStatus": None,
        "fetchedAt": fetched_at,
        "contentType": None,
        "sha256": None,
        "bytesStored": 0,
        "truncated": False,
        "robots": robots_note,
        "flags": flags,
        "error": detail,
        "pageTitle": None,
        "bodyFile": None,
        "extractFile": extract_path.name,
        "userAgent": USER_AGENT,
    }
    meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    return meta


def render_index(sources: list[dict], records: list[dict], generated_at: str) -> None:
    by_id = {record["sourceId"]: record for record in records}
    lines = [
        "# Ionity global compliance library",
        "",
        "In-repo index of public AI, privacy, and intellectual-property standards.",
        "Each entry is a short Ionity summary, the official or publisher link, the attribution, and the date this sync last checked the URL.",
        "",
        "This repository does not deploy ionity.co.za. Nothing here is published to",
        "https://ionity.co.za/compliance-global or https://ionity.co.za/world-standards.",
        "",
        "Firm and commercial trackers are secondary maps. Their articles are not copied into this index.",
        "Open the linked original. Snapshots under `snapshots/` are for internal refresh and the ZIP corpus only.",
        "",
        f"Sync cadence: every {CADENCE_DAYS} days. This file was generated {generated_at}.",
        "The sync script does not send email and does not call a webhook.",
        "",
        "No machine-learning conversation logs were present in this repository, so no extra topic was selected from private logs.",
        "",
    ]
    current = None
    for source in sources:
        section = source["section"]
        if section != current:
            current = section
            lines.extend(["", f"## {section}", ""])
        record = by_id[source["id"]]
        status = record["indexStatus"]
        checked = record["fetchedAt"]
        lines.extend(
            [
                f"### {source['title']}",
                "",
                f"- Source id: `{source['id']}`",
                f"- URL: {source['url']}",
                f"- Jurisdiction: {source['jurisdiction']}",
                f"- Topic: {source['topic']}",
                f"- Attribution: {source['attribution']}",
                f"- Last checked: {checked}",
                f"- Index status: {status}",
                "",
                source["summary"],
                "",
            ]
        )
    INDEX_PATH.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")


def render_rag(sources: list[dict], records: list[dict]) -> None:
    by_id = {record["sourceId"]: record for record in records}
    chunks = []
    md_parts = [
        "# Compliance RAG chunks",
        "",
        "One chunk per tracked source. Fields are title, url, jurisdiction, topic, summary, and source id.",
        "Summaries are Ionity's short descriptions. They are not reproductions of the linked pages.",
        "",
    ]
    rag_dir = ROOT / "rag" / "chunks"
    rag_dir.mkdir(parents=True, exist_ok=True)
    for source in sources:
        record = by_id[source["id"]]
        chunk = {
            "title": source["title"],
            "url": source["url"],
            "jurisdiction": source["jurisdiction"],
            "topic": source["topic"],
            "summary": source["summary"],
            "sourceId": source["id"],
            "lastChecked": record["fetchedAt"],
            "indexStatus": record["indexStatus"],
        }
        chunks.append(chunk)
        chunk_path = rag_dir / f"{source['id']}.md"
        chunk_path.write_text(
            "\n".join(
                [
                    "---",
                    f"title: {json.dumps(source['title'])}",
                    f"url: {json.dumps(source['url'])}",
                    f"jurisdiction: {json.dumps(source['jurisdiction'])}",
                    f"topic: {json.dumps(source['topic'])}",
                    f"sourceId: {json.dumps(source['id'])}",
                    "---",
                    "",
                    source["summary"],
                    "",
                ]
            ),
            encoding="utf-8",
        )
        md_parts.extend(
            [
                f"## {source['title']}",
                "",
                f"- url: {source['url']}",
                f"- jurisdiction: {source['jurisdiction']}",
                f"- topic: {source['topic']}",
                f"- sourceId: {source['id']}",
                "",
                source["summary"],
                "",
            ]
        )
    RAG_JSON_PATH.write_text(json.dumps(chunks, indent=2) + "\n", encoding="utf-8")
    RAG_MD_PATH.write_text("\n".join(md_parts).rstrip() + "\n", encoding="utf-8")


def write_manifest(sources: list[dict], records: list[dict], generated_at: str) -> None:
    by_id = {record["sourceId"]: record for record in records}
    tracked = []
    for source in sources:
        record = by_id[source["id"]]
        tracked.append(
            {
                "id": source["id"],
                "title": source["title"],
                "url": source["url"],
                "jurisdiction": source["jurisdiction"],
                "topic": source["topic"],
                "attribution": source["attribution"],
                "indexStatus": record["indexStatus"],
                "httpStatus": record["httpStatus"],
                "contentSha256": record["sha256"],
                "lastFetchedIso": record["fetchedAt"],
                "flags": record["flags"],
            }
        )
    manifest = {
        "name": "Ionity Sally compliance library feed",
        "description": (
            "Metadata feed for the in-repo global compliance library. "
            "sally.ionity.co.za is not in this repository, so this file is the feed the site can point at later. "
            "No reminder webhook is configured."
        ),
        "trackedSources": tracked,
        "syncPolicy": {
            "refreshCadenceDays": CADENCE_DAYS,
            "lastIndexedIso": generated_at,
        },
    }
    MANIFEST_PATH.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


def write_zip() -> str | None:
    if ZIP_PATH.exists():
        ZIP_PATH.unlink()
    archive = shutil.make_archive(str(ZIP_PATH.with_suffix("")), "zip", ROOT.parent, ROOT.name)
    note = None
    try:
        STORE_ZIP.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(archive, STORE_ZIP)
    except OSError as exc:
        note = f"Store copy failed: {exc}"
    return note


def index_status(flags: list[str]) -> str:
    if "robots-disallow" in flags:
        return "skipped-robots"
    if "blocked" in flags:
        return "blocked"
    if "fetch-failed" in flags:
        return "fetch-failed"
    if "thin-content" in flags:
        return "thin-content"
    return "indexed"


def sync_one(source: dict, previous: dict | None, now: datetime, robots_cache: dict) -> dict:
    fetched_at = iso(now)
    prior_fetch = (previous or {}).get("lastFetchedIso")
    prior_hash = (previous or {}).get("contentSha256")
    stale = False
    days = age_days(prior_fetch, now)
    if days is None or days > CADENCE_DAYS:
        # First index is not stale. Stale means a previous snapshot is older than the cadence
        # or a failed refresh left only an old snapshot.
        if days is not None and days > CADENCE_DAYS:
            stale = True

    allowed, robots_note = allowed_by_robots(source["url"], robots_cache)
    if not allowed:
        flags = ["robots-disallow"]
        if stale:
            flags.append("stale")
        meta = write_failure_marker(
            source,
            flags,
            "Skipped because robots.txt disallows this user agent. The URL stays in the index.",
            fetched_at,
            robots_note,
        )
        meta["indexStatus"] = index_status(flags)
        meta["changed"] = False
        return meta

    result = fetch(source["url"], MAX_BODY_BYTES)
    if result["status"] is None and result["error"]:
        time.sleep(3)
        result = fetch(source["url"], MAX_BODY_BYTES)
    if result["status"] == 429:
        time.sleep(15)
        result = fetch(source["url"], MAX_BODY_BYTES)
    if result["body"] and not looks_blocked(result["status"], result["body"]):
        refresh = meta_refresh_target(result["body"], result["final_url"] or source["url"])
        if refresh:
            time.sleep(0.5)
            followed = fetch(refresh, MAX_BODY_BYTES)
            if followed["body"] and not looks_blocked(followed["status"], followed["body"]):
                result = followed

    flags: list[str] = []
    if result["error"] and result["status"] is None:
        flags.append("fetch-failed")
    elif looks_blocked(result["status"], result["body"]):
        flags.append("blocked")
    elif result["status"] not in {200, 202, 203}:
        flags.append("fetch-failed")

    digest = hashlib.sha256(result["body"]).hexdigest() if result["body"] else None
    success = "blocked" not in flags and "fetch-failed" not in flags
    if success and prior_hash and digest and prior_hash != digest:
        flags.append("changed")
    if stale:
        flags.append("stale")
    if result["truncated"]:
        flags.append("truncated")
    if not flags and success:
        flags.append("unchanged" if prior_hash else "initial")

    meta = write_snapshot(source, result, flags, fetched_at, robots_note)
    extract_file = SNAPSHOT_DIR / f"{source['id']}.extract.txt"
    extract_text = extract_file.read_text(encoding="utf-8") if extract_file.exists() else ""
    pdf_note = extract_text.lower().startswith("pdf snapshot")
    if success and not pdf_note and len(extract_text.strip()) < 240:
        flags.append("thin-content")
        meta["flags"] = flags
        meta_path = SNAPSHOT_DIR / f"{source['id']}.meta.json"
        stored = json.loads(meta_path.read_text(encoding="utf-8"))
        stored["flags"] = flags
        meta_path.write_text(json.dumps(stored, indent=2) + "\n", encoding="utf-8")
    meta["indexStatus"] = index_status(flags)
    meta["changed"] = "changed" in flags
    return meta


def main() -> int:
    if any(arg.startswith("--webhook") or arg in {"--email", "--notify"} for arg in sys.argv[1:]):
        print("This sync does not send email or call webhooks.", file=sys.stderr)
        return 2

    now = utc_now()
    generated_at = iso(now)
    sources = load_sources()
    state = load_state()
    previous = state.get("sources", {})
    robots_cache: dict[str, tuple[str, RobotFileParser | None]] = {}
    records = []

    SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True)
    (ROOT / "rag").mkdir(parents=True, exist_ok=True)

    for index, source in enumerate(sources):
        if index:
            time.sleep(REQUEST_GAP_SECONDS)
        print(f"[{index + 1}/{len(sources)}] {source['id']}", flush=True)
        record = sync_one(source, previous.get(source["id"]), utc_now(), robots_cache)
        records.append(record)
        print(
            f"    {record['indexStatus']} http={record.get('httpStatus')} flags={','.join(record.get('flags') or [])}",
            flush=True,
        )

    render_index(sources, records, generated_at)
    render_rag(sources, records)
    write_manifest(sources, records, generated_at)

    new_state = {
        "lastIndexedIso": generated_at,
        "refreshCadenceDays": CADENCE_DAYS,
        "userAgent": USER_AGENT,
        "sources": {
            record["sourceId"]: {
                "contentSha256": record.get("sha256"),
                "lastFetchedIso": record.get("fetchedAt"),
                "httpStatus": record.get("httpStatus"),
                "indexStatus": record.get("indexStatus"),
                "flags": record.get("flags"),
            }
            for record in records
        },
    }
    STATE_PATH.write_text(json.dumps(new_state, indent=2) + "\n", encoding="utf-8")
    LOG_PATH.write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")

    store_note = write_zip()
    indexed = [r for r in records if r["indexStatus"] == "indexed"]
    skipped = [r for r in records if r["indexStatus"] != "indexed"]
    changed = [r["sourceId"] for r in records if "changed" in (r.get("flags") or [])]
    stale = [r["sourceId"] for r in records if "stale" in (r.get("flags") or [])]
    print(f"indexed {len(indexed)} / {len(records)}")
    print("skipped " + ", ".join(f"{r['sourceId']}:{r['indexStatus']}" for r in skipped) or "skipped none")
    print("changed " + (", ".join(changed) or "none"))
    print("stale " + (", ".join(stale) or "none"))
    print(f"zip {ZIP_PATH}")
    if store_note:
        print(store_note)
    else:
        print(f"store {STORE_ZIP}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
