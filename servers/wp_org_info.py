#!/usr/bin/env python3
"""MCP server: plugin, theme and core version facts from the public no-key WordPress.org API, plus 'am I behind?' comparison."""
import json, os, re, sys, urllib.parse
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
import _http

# Source: public WordPress.org API, no key needed (checked live 2026-12-15):
#   https://api.wordpress.org/plugins/info/1.2/?action=plugin_information&request[slug]=<slug>
#   https://api.wordpress.org/themes/info/1.2/?action=theme_information&request[slug]=<slug>
#   https://api.wordpress.org/core/version-check/1.7/
# Limits: reports version and metadata only, NOT vulnerabilities (use a vulnerability database for that). Premium or
# self-hosted plugins that are not on wordpress.org are reported as "not found". active_installs is a rounded
# bracket (for example 500000 means 500,000+), not an exact count. Nothing is cached on disk.
s = Server("wp-org-info", "0.1.0")
BASE = "https://api.wordpress.org"
SLUG = re.compile(r"^[a-z0-9][a-z0-9_.\-]{0,99}$")
CAP = 50


def _slug(slug):
    slug = (slug or "").strip().lower() if isinstance(slug, str) else ""
    if not SLUG.match(slug):
        raise ValueError("slug must be a wordpress.org slug: lowercase letters, digits, - _ . (max 100 characters)")
    return slug


def _fetch(url):
    """Return (status, parsed_json_or_None). Network errors become ValueError."""
    try:
        status, _, body = _http.get(url, max_bytes=1024 * 1024)
    except OSError as e:
        raise ValueError(f"could not reach api.wordpress.org: {e}")
    try:
        return status, json.loads(body.decode("utf-8", "replace"))
    except ValueError:
        return status, None


def _vkey(v):
    """Sortable key: numeric parts, and a pre-release suffix (-beta, -RC1) sorts before the plain release."""
    v = str(v).strip().lstrip("vV")
    m = re.match(r"^(\d+(?:\.\d+)*)(.*)$", v)
    if not m:
        raise ValueError(f"cannot parse version: {v[:30]!r}")
    nums = [int(x) for x in m.group(1).split(".")]
    while len(nums) > 1 and nums[-1] == 0:
        nums.pop()
    pre = m.group(2).strip().lstrip("-.+ ").lower()
    return (tuple(nums), 0 if pre else 1, pre)


def compare(local, latest):
    a, b = _vkey(local), _vkey(latest)
    return "behind" if a < b else "ahead" if a > b else "up_to_date"


def _stars(r):
    return round(r / 20, 1) if isinstance(r, (int, float)) else None


def plugin_facts(slug, status, j):
    """Shape a plugin_information response (any status) into a small, honest summary."""
    if not isinstance(j, dict) or (status == 404 and not j.get("error")):
        return {"slug": slug, "found": False, "status": "not_found", "message": "No such plugin on wordpress.org (could also be a premium/self-hosted plugin)."}
    if j.get("closed") or j.get("error") == "closed":
        return {"slug": slug, "found": True, "status": "closed", "name": j.get("name"),
                "closed_date": j.get("closed_date"), "reason": j.get("reason"),
                "message": "This plugin is CLOSED on wordpress.org and cannot be downloaded or updated from there. Plan a replacement. " + str(j.get("description") or "")[:200]}
    if j.get("error"):
        return {"slug": slug, "found": False, "status": "not_found", "message": str(j["error"])[:200]}
    return {"slug": slug, "found": True, "status": "open", "name": j.get("name"), "version": j.get("version"),
            "tested_up_to": j.get("tested"), "requires_wp": j.get("requires") or None, "requires_php": j.get("requires_php") or None,
            "last_updated": j.get("last_updated"), "active_installs": j.get("active_installs"),
            "rating_out_of_5": _stars(j.get("rating")), "num_ratings": j.get("num_ratings"),
            "notes": ["active_installs is a rounded bracket.", "Version facts only; no vulnerability data."]}


def theme_facts(slug, status, j):
    if not isinstance(j, dict) or j.get("error") or (status == 404):
        return {"slug": slug, "found": False, "status": "not_found",
                "message": (str(j.get("error"))[:200] if isinstance(j, dict) and j.get("error") else "No such theme on wordpress.org (could also be a premium/custom theme).")}
    return {"slug": slug, "found": True, "status": "open", "name": j.get("name"), "version": j.get("version"),
            "requires_wp": j.get("requires") or None, "requires_php": j.get("requires_php") or None,
            "last_updated": j.get("last_updated"), "active_installs": j.get("active_installs"),
            "rating_out_of_5": _stars(j.get("rating")), "num_ratings": j.get("num_ratings"),
            "notes": ["Version facts only; no vulnerability data."]}


def core_facts(j):
    offers = (j or {}).get("offers") if isinstance(j, dict) else None
    if not offers:
        raise ValueError("unexpected response from core version-check")
    latest = next((o for o in offers if o.get("response") in ("upgrade", "latest")), offers[0])
    branches = [{"version": o.get("version"), "php_version": o.get("php_version"), "mysql_version": o.get("mysql_version")}
                for o in offers if o.get("response") == "autoupdate"]
    return {"latest_version": latest.get("version"), "php_required": latest.get("php_version"), "mysql_required": latest.get("mysql_version"),
            "latest_per_branch": branches[:CAP],
            "notes": ["latest_per_branch lists the newest release of each branch still offered by WordPress.org; older branches there get security fixes only on a best-effort basis."]}


def fetch_plugin(slug):
    slug = _slug(slug)
    st, j = _fetch(f"{BASE}/plugins/info/1.2/?action=plugin_information&request[slug]={urllib.parse.quote(slug)}")
    return plugin_facts(slug, st, j)


def fetch_theme(slug):
    slug = _slug(slug)
    st, j = _fetch(f"{BASE}/themes/info/1.2/?action=theme_information&request[slug]={urllib.parse.quote(slug)}&request[fields][active_installs]=1&request[fields][last_updated]=1")
    return theme_facts(slug, st, j)


def fetch_core():
    st, j = _fetch(f"{BASE}/core/version-check/1.7/")
    if st != 200:
        raise ValueError(f"HTTP {st} from api.wordpress.org")
    return core_facts(j)


@s.tool("plugin_info", "Facts about a plugin from the public WordPress.org API: latest version, tested-up-to, requires WP/PHP, last updated, active installs (rounded), rating. Says clearly if the plugin is closed/removed or not found. Version facts only, no vulnerability data; premium plugins are not listed.",
        {"slug": {"type": "string", "description": "plugin slug, e.g. hello-dolly"}}, ["slug"])
def plugin_info(slug):
    return fetch_plugin(slug)


@s.tool("theme_info", "Facts about a theme from the public WordPress.org API: latest version, requires WP/PHP, last updated, active installs (rounded), rating. Says if not found. Version facts only; premium themes are not listed.",
        {"slug": {"type": "string", "description": "theme slug, e.g. twentytwentyfour"}}, ["slug"])
def theme_info(slug):
    return fetch_theme(slug)


@s.tool("latest_core", "Latest WordPress core version from the public WordPress.org version-check API, with the PHP/MySQL it needs and the newest release in each branch still offered.")
def latest_core():
    return fetch_core()


@s.tool("compare_versions", "Say whether a local version is behind the latest on WordPress.org. kind is plugin (default), theme or core; slug is required except for core. A closed plugin is reported as closed, not as 'behind'. Compares version numbers only.",
        {"local_version": {"type": "string"}, "slug": {"type": "string"}, "kind": {"type": "string", "enum": ["plugin", "theme", "core"]}}, ["local_version"])
def compare_versions(local_version, slug=None, kind="plugin"):
    if not isinstance(local_version, str) or not local_version.strip():
        raise ValueError("local_version is required, e.g. '5.8.1'")
    if kind not in ("plugin", "theme", "core"):
        raise ValueError("kind must be plugin, theme or core")
    _vkey(local_version)
    if kind == "core":
        info = fetch_core()
        latest = info["latest_version"]
        r = {"kind": "core", "local_version": local_version.strip(), "latest_version": latest, "result": compare(local_version, latest)}
        branch = next((b["version"] for b in info["latest_per_branch"]
                       if b["version"] and _vkey(b["version"])[0][:2] == _vkey(local_version)[0][:2]), None)
        if branch and r["result"] == "behind":
            r["latest_in_same_branch"] = branch
        return r
    if not slug:
        raise ValueError("slug is required for plugin and theme")
    info = fetch_plugin(slug) if kind == "plugin" else fetch_theme(slug)
    r = {"kind": kind, "slug": info["slug"], "local_version": local_version.strip()}
    if info["status"] == "closed":
        r.update(result="closed", message=info["message"])
    elif not info["found"]:
        r.update(result="not_found", message=info["message"])
    else:
        r.update(latest_version=info["version"], result=compare(local_version, info["version"]))
    r["notes"] = ["Compares version numbers only; check the changelog before updating."]
    return r


if __name__ == "__main__":
    s.run()
