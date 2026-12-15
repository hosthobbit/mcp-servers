"""MCP server: free, no-login app research (Apple iTunes API + Hacker News)."""
"""MCP server: free, no-login app research (Apple iTunes API + Hacker News)."""
import json, os, sys, time, urllib.parse, urllib.request
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server

UA = "mcp-appstore-research/0.1 (open-source)"
_last = [0.0]
s = Server("appstore-research", "0.1.0")


def get(url):
    wait = 1.0 - (time.time() - _last[0])
    if wait > 0:
        time.sleep(wait)
    _last[0] = time.time()
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": UA}), timeout=20) as r:
        return json.loads(r.read().decode("utf-8"))


def slim(a):
    k = ["trackId", "trackName", "sellerName", "primaryGenreName", "price", "currency", "averageUserRating",
         "userRatingCount", "version", "currentVersionReleaseDate", "releaseDate", "trackViewUrl"]
    return {x: a.get(x) for x in k}


def country(c):
    c = (c or "gb").lower()
    if len(c) != 2 or not c.isalpha():
        raise ValueError("country must be a 2-letter code such as gb or us")
    return c


@s.tool("itunes_search", "Search the Apple App Store (free API). Returns name, seller, rating, rating count, version, dates, URL.",
        {"term": {"type": "string"}, "country": {"type": "string", "default": "gb"}, "limit": {"type": "integer", "default": 10}}, ["term"])
def itunes_search(term, country_code=None, limit=10, **kw):
    c = country(kw.get("country", country_code))
    q = urllib.parse.urlencode({"term": term, "country": c, "entity": "software", "limit": max(1, min(int(limit), 50))})
    return [slim(a) for a in get(f"https://itunes.apple.com/search?{q}").get("results", [])]


@s.tool("itunes_lookup", "Look up one App Store app by numeric id.",
        {"app_id": {"type": "integer"}, "country": {"type": "string", "default": "gb"}}, ["app_id"])
def itunes_lookup(app_id, **kw):
    q = urllib.parse.urlencode({"id": int(app_id), "country": country(kw.get("country"))})
    return [slim(a) for a in get(f"https://itunes.apple.com/lookup?{q}").get("results", [])]


@s.tool("itunes_reviews", "Most recent App Store reviews for an app id (rating, title, text, version).",
        {"app_id": {"type": "integer"}, "country": {"type": "string", "default": "gb"}, "pages": {"type": "integer", "default": 1}}, ["app_id"])
def itunes_reviews(app_id, pages=1, **kw):
    c, out = country(kw.get("country")), []
    for p in range(1, max(1, min(int(pages), 5)) + 1):
        d = get(f"https://itunes.apple.com/{c}/rss/customerreviews/page={p}/id={int(app_id)}/sortby=mostrecent/json")
        e = d.get("feed", {}).get("entry", [])
        e = e if isinstance(e, list) else [e]
        g = lambda x, k: (x.get(k) or {}).get("label")
        out += [{"rating": g(x, "im:rating"), "title": g(x, "title"), "text": g(x, "content"), "version": g(x, "im:version")}
                for x in e if "im:rating" in x]
    return out


@s.tool("hn_search", "Search Hacker News (Algolia API) for discussion of a topic.",
        {"query": {"type": "string"}, "limit": {"type": "integer", "default": 10}}, ["query"])
def hn_search(query, limit=10):
    q = urllib.parse.urlencode({"query": query, "hitsPerPage": max(1, min(int(limit), 30))})
    return [{"title": h.get("title"), "url": h.get("url"), "points": h.get("points"), "date": h.get("created_at"),
             "hn": f"https://news.ycombinator.com/item?id={h.get('objectID')}"} for h in get(f"https://hn.algolia.com/api/v1/search?{q}").get("hits", [])]


if __name__ == "__main__":
    s.run()
