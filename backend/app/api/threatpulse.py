
"""ThreatPulse - Curated cybersecurity threat feeds from official sources."""

import hashlib
import logging
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from time import struct_time
from typing import Any
from urllib.parse import quote

import feedparser
import requests

logger = logging.getLogger("cybersentinel.threatpulse")

REQUEST_TIMEOUT = 20
ACSC_REQUEST_TIMEOUT = 12

THREATPULSE_FEEDS: dict[str, dict[str, Any]] = {
    "cisa_kev": {
        "name": "CISA Known Exploited Vulnerabilities",
        "url": (
            "https://www.cisa.gov/sites/default/files/feeds/"
            "known_exploited_vulnerabilities.json"
        ),
        "type": "json",
    },
    "ncsc_uk": {
        "name": "NCSC UK - Advisories and Alerts",
        "url": "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml",
        "type": "rss",
    },
    "acsc_au": {
        "name": "ACSC - Cyber Security Alerts & Advisories",
        "url": "https://www.cyber.gov.au/acsc/view-all-content/alerts/rss",
        "fallback_urls": [
            "https://www.cyber.gov.au/rss/alerts",
            "https://www.cyber.gov.au/rss/advisories",
            "https://www.cyber.gov.au/acsc/view-all-content/advisories/rss",
        ],
        "type": "rss",
        "timeout": ACSC_REQUEST_TIMEOUT,
    },
    "cert_eu": {
        "name": "CERT-EU - Security Advisories",
        "url": "https://cert.europa.eu/publications/security-advisories-rss",
        "type": "rss",
    },
}

_cache: dict[str, dict[str, Any]] = {
    "feed_key": {},
    "last_refresh": {},
    "failure_count": {},
    "last_failure": {},
    "parse_success": {},
}


def _content_hash(title: str, link: str, published: str | None) -> str:
    """Generate a stable SHA-256 hash for advisory deduplication."""
    raw = f"{title}|{link}|{published or ''}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _record_failure(feed_key: str, error: Exception | str) -> None:
    """Record a failed feed refresh without discarding cached advisories."""
    _cache["failure_count"][feed_key] = (
        _cache["failure_count"].get(feed_key, 0) + 1
    )
    _cache["last_failure"][feed_key] = datetime.now(timezone.utc)
    _cache["parse_success"][feed_key] = False

    logger.error("ThreatPulse feed failure [%s]: %s", feed_key, error)


def _parse_datetime(value: Any) -> datetime:
    """Convert common RSS/Atom date representations into UTC."""
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, struct_time):
        parsed = datetime(*value[:6], tzinfo=timezone.utc)
    elif isinstance(value, (list, tuple)) and len(value) >= 6:
        parsed = datetime(*value[:6], tzinfo=timezone.utc)
    elif isinstance(value, str) and value.strip():
        raw = value.strip()

        try:
            parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            parsed = parsedate_to_datetime(raw)
    else:
        return datetime.now(timezone.utc)

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)

    return parsed.astimezone(timezone.utc)


def _normalize_advisory(
    feed_key: str,
    feed_config: dict[str, Any],
    title: str,
    description: str,
    link: str,
    published: Any,
) -> dict[str, Any] | None:
    """Normalize one advisory into the existing ThreatPulse data format."""
    title = str(title or "").strip()
    description = str(description or "").strip()
    link = str(link or "").strip()

    if not title or not link:
        return None

    published_dt = _parse_datetime(published)
    published_text = published_dt.isoformat()

    return {
        "feed_key": feed_key,
        "source_name": feed_config["name"],
        "title": title,
        "description": description,
        "link": link,
        "published": published_dt,
        "content_hash": _content_hash(title, link, published_text),
    }


def _parse_cisa_kev(
    feed_key: str,
    feed_config: dict[str, Any],
    response: requests.Response,
) -> list[dict[str, Any]]:
    """Parse CISA's official Known Exploited Vulnerabilities JSON catalog."""
    payload = response.json()
    vulnerabilities = payload.get("vulnerabilities")

    if not isinstance(vulnerabilities, list) or not vulnerabilities:
        raise ValueError("CISA KEV returned no vulnerability records.")

    advisories: list[dict[str, Any]] = []

    for item in vulnerabilities:
        if not isinstance(item, dict):
            continue

        cve_id = str(item.get("cveID") or "").strip()
        if not cve_id:
            continue

        title = (
            item.get("vulnerabilityName")
            or f"{item.get('vendorProject', 'Unknown vendor')} - "
            f"{item.get('product', 'Unknown product')} ({cve_id})"
        )

        description_parts = [
            str(item.get("shortDescription") or "").strip(),
            f"Vendor: {item.get('vendorProject', 'Unknown')}",
            f"Product: {item.get('product', 'Unknown')}",
            f"Required action: {item.get('requiredAction', 'Not specified')}",
            f"Due date: {item.get('dueDate', 'Not specified')}",
            (
                "Known ransomware campaign use: "
                f"{item.get('knownRansomwareCampaignUse', 'Unknown')}"
            ),
        ]

        notes = str(item.get("notes") or "").strip()
        if notes:
            description_parts.append(f"Notes: {notes}")

        advisory = _normalize_advisory(
            feed_key=feed_key,
            feed_config=feed_config,
            title=str(title),
            description=" | ".join(part for part in description_parts if part),
            link=f"https://nvd.nist.gov/vuln/detail/{quote(cve_id)}",
            published=item.get("dateAdded"),
        )

        if advisory:
            advisories.append(advisory)

    if not advisories:
        raise ValueError("CISA KEV JSON contained no valid vulnerability records.")

    return advisories


def _parse_rss_response(
    feed_key: str,
    feed_config: dict[str, Any],
    response: requests.Response,
) -> list[dict[str, Any]]:
    """Parse an RSS/Atom response into normalized advisories."""
    if feed_config.get("type", "rss") == "json":
        return _parse_cisa_kev(feed_key, feed_config, response)

    parsed = feedparser.parse(response.content)
    entries = getattr(parsed, "entries", [])

    if not entries:
        bozo_exception = getattr(parsed, "bozo_exception", None)
        reason = (
            str(bozo_exception)
            if bozo_exception
            else "Feed returned no entries."
        )
        raise ValueError(reason)

    advisories: list[dict[str, Any]] = []

    for entry in entries:
        try:
            title = entry.get("title", "")
            description = (
                entry.get("summary")
                or entry.get("description")
                or ""
            )
            link = entry.get("link", "")

            published = (
                entry.get("published_parsed")
                or entry.get("updated_parsed")
                or entry.get("published")
                or entry.get("updated")
            )

            advisory = _normalize_advisory(
                feed_key=feed_key,
                feed_config=feed_config,
                title=title,
                description=description,
                link=link,
                published=published,
            )

            if advisory:
                advisories.append(advisory)

        except Exception as exc:
            logger.warning(
                "ThreatPulse entry parse error [%s]: %s",
                feed_key,
                exc,
            )

    if not advisories:
        raise ValueError("RSS feed contained no valid advisories.")

    return advisories


def _parse_rss_feed(
    feed_key: str,
    feed_config: dict[str, Any],
) -> list[dict[str, Any]]:
    """Fetch and parse a feed, trying configured fallback URLs if necessary."""
    urls = [feed_config["url"]]
    urls.extend(feed_config.get("fallback_urls", []))

    errors: list[str] = []
    timeout = feed_config.get("timeout", REQUEST_TIMEOUT)

    for index, url in enumerate(urls):
        try:
            logger.info(
                "ThreatPulse fetching [%s], endpoint %s/%s: %s",
                feed_key,
                index + 1,
                len(urls),
                url,
            )

            response = requests.get(
                url,
                timeout=timeout,
                headers={
                    "User-Agent": "CyberSentinel-ThreatPulse/1.0",
                    "Accept": (
                        "application/json, application/rss+xml, "
                        "application/atom+xml, application/xml, text/xml"
                    ),
                },
            )

            response.raise_for_status()

            advisories = _parse_rss_response(
                feed_key,
                feed_config,
                response,
            )

            _cache["parse_success"][feed_key] = True

            logger.info(
                "ThreatPulse feed success [%s] using %s (%s advisories)",
                feed_key,
                url,
                len(advisories),
            )

            return advisories

        except Exception as exc:
            errors.append(f"{url}: {exc}")

            if index < len(urls) - 1:
                logger.warning(
                    "ThreatPulse endpoint failed [%s], trying fallback: %s",
                    feed_key,
                    exc,
                )

    _record_failure(feed_key, " | ".join(errors))
    return []


def _load_cache() -> None:
    """Load persistent ThreatPulse cache from the existing MongoDB collection."""
    from pymongo import MongoClient

    from app.core.config import get_settings

    client = None

    try:
        settings = get_settings()

        if not settings.mongodb_uri:
            return

        client = MongoClient(
            settings.mongodb_uri,
            serverSelectionTimeoutMS=2000,
            tz_aware=True,
        )

        db = client[settings.mongodb_db_name or "cybersentinel"]

        for feed_key in THREATPULSE_FEEDS:
            doc = db["threatpulse_cache"].find_one({"feed_key": feed_key})

            if not doc:
                continue

            advisories = doc.get("advisories", {})
            if not isinstance(advisories, dict):
                advisories = {}

            _cache["feed_key"][feed_key] = advisories

            last_refresh = doc.get("last_refresh")
            if last_refresh:
                _cache["last_refresh"][feed_key] = (
                    last_refresh
                    if isinstance(last_refresh, datetime)
                    else datetime.fromisoformat(last_refresh)
                )

            _cache["failure_count"][feed_key] = int(
                doc.get("failure_count", 0)
            )

            last_failure = doc.get("last_failure")
            if last_failure:
                _cache["last_failure"][feed_key] = (
                    last_failure
                    if isinstance(last_failure, datetime)
                    else datetime.fromisoformat(last_failure)
                )

    except Exception:
        logger.exception("ThreatPulse cache load error")

    finally:
        if client is not None:
            client.close()


def _save_cache() -> None:
    """Persist existing per-feed cache state to MongoDB."""
    from pymongo import MongoClient

    from app.core.config import get_settings

    client = None

    try:
        settings = get_settings()

        if not settings.mongodb_uri:
            return

        client = MongoClient(
            settings.mongodb_uri,
            serverSelectionTimeoutMS=2000,
            tz_aware=True,
        )

        db = client[settings.mongodb_db_name or "cybersentinel"]

        for feed_key in THREATPULSE_FEEDS:
            last_refresh = _cache["last_refresh"].get(feed_key)
            last_failure = _cache["last_failure"].get(feed_key)

            doc = {
                "feed_key": feed_key,
                "advisories": _cache["feed_key"].get(feed_key, {}),
                "last_refresh": (
                    last_refresh.isoformat() if last_refresh else None
                ),
                "failure_count": _cache["failure_count"].get(feed_key, 0),
                "last_failure": (
                    last_failure.isoformat() if last_failure else None
                ),
            }

            db["threatpulse_cache"].replace_one(
                {"feed_key": feed_key},
                doc,
                upsert=True,
            )

    except Exception:
        logger.exception("ThreatPulse cache save error")

    finally:
        if client is not None:
            client.close()


def refresh_all_feeds() -> dict[str, dict[str, Any]]:
    """Refresh all feeds while retaining cached advisories on failures."""
    results: dict[str, dict[str, Any]] = {}

    for feed_key, feed_config in THREATPULSE_FEEDS.items():
        existing = _cache["feed_key"].get(feed_key, {})

        _cache["feed_key"].setdefault(feed_key, {})

        # Reset before attempting this refresh to prevent stale success state.
        _cache["parse_success"][feed_key] = False

        new_advisories = _parse_rss_feed(feed_key, feed_config)

        if not _cache["parse_success"].get(feed_key, False):
            results[feed_key] = {
                "advisories": len(existing),
                "new": 0,
                "old": len(existing),
                "last_refresh": _cache["last_refresh"].get(feed_key),
                "success": False,
            }
            continue

        merged = dict(existing)

        for advisory in new_advisories:
            content_hash = advisory["content_hash"]
            previous = existing.get(content_hash)

            if previous is None:
                merged[content_hash] = advisory
            elif advisory["published"] > previous.get(
                "published", datetime.min.replace(tzinfo=timezone.utc)
            ):
                merged[content_hash] = advisory

        now = datetime.now(timezone.utc)

        _cache["feed_key"][feed_key] = merged
        _cache["last_refresh"][feed_key] = now
        _cache["failure_count"][feed_key] = 0
        _cache["last_failure"][feed_key] = None

        results[feed_key] = {
            "advisories": len(merged),
            "new": sum(
                1
                for advisory in new_advisories
                if advisory["content_hash"] not in existing
            ),
            "old": len(existing),
            "last_refresh": now,
            "success": True,
        }

    _save_cache()

    return results


def get_all_advisories() -> dict[str, dict[str, Any]]:
    """Return cached advisories keyed by feed."""
    return {
        feed_key: _cache["feed_key"][feed_key]
        for feed_key in THREATPULSE_FEEDS
        if feed_key in _cache["feed_key"]
    }


def get_failure_status() -> dict[str, dict[str, Any]]:
    """Return per-feed refresh status."""
    status: dict[str, dict[str, Any]] = {}

    for feed_key in THREATPULSE_FEEDS:
        failure_count = _cache["failure_count"].get(feed_key, 0)
        last_refresh = _cache["last_refresh"].get(feed_key)

        status[feed_key] = {
            "last_refresh": last_refresh,
            "failure_count": failure_count,
            "last_failure": _cache["last_failure"].get(feed_key),
            "success": (
                failure_count == 0
                and last_refresh is not None
            ),
        }

    return status


_load_cache()
