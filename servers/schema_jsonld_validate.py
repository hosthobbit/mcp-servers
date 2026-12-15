#!/usr/bin/env python3
"""MCP server: extract and validate JSON-LD structured data (syntax plus required/recommended properties for common schema.org types)."""
import json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
from html_meta_extract import parse, get_html

# Limits: checks JSON syntax and a small in-code table of properties for 7 common types. It is NOT Google's Rich
# Results Test and does not guarantee rich-result eligibility. Tables are hand-written from Google Search Central
# structured-data guidance (https://developers.google.com/search/docs/appearance/structured-data) as understood
# in Dec 2026; requirements change, so check the official source. Microdata and RDFa are not parsed.
s = Server("schema-jsonld-validate", "0.1.0")
CAP = 60

# type -> required, recommended, any_of (at least one of these)
TYPES = {
    "Organization": {"required": ["name"], "recommended": ["url", "logo", "sameAs", "contactPoint", "address"]},
    "LocalBusiness": {"required": ["name", "address"], "recommended": ["telephone", "openingHoursSpecification", "geo", "url", "image", "priceRange"]},
    "Product": {"required": ["name"], "recommended": ["image", "description", "sku", "brand"], "any_of": ["offers", "review", "aggregateRating"]},
    "Article": {"required": ["headline"], "recommended": ["image", "datePublished", "dateModified", "author", "publisher"]},
    "FAQPage": {"required": ["mainEntity"], "recommended": []},
    "BreadcrumbList": {"required": ["itemListElement"], "recommended": []},
    "WebSite": {"required": ["url"], "recommended": ["name", "potentialAction"]},
}
ALIASES = {"NewsArticle": "Article", "BlogPosting": "Article", "TechArticle": "Article", "ScholarlyArticle": "Article",
           **{t: "LocalBusiness" for t in ("Restaurant", "Store", "Dentist", "Physician", "HealthAndBeautyBusiness", "HairSalon", "BeautySalon",
              "AutoRepair", "Plumber", "Electrician", "RealEstateAgent", "LegalService", "FoodEstablishment", "CafeOrCoffeeShop", "Hotel",
              "LodgingBusiness", "ProfessionalService", "HomeAndConstructionBusiness", "FinancialService", "AccountingService", "Bakery", "BarOrPub",
              "ChildCare", "SportsActivityLocation", "GymOrHealthClub", "MedicalBusiness", "AutomotiveBusiness", "EntertainmentBusiness")},
           "Corporation": "Organization", "NGO": "Organization", "OnlineStore": "Organization", "EducationalOrganization": "Organization"}
URL_PROPS = ("url", "logo", "image", "sameAs")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:?\d{2})?)?$")


def _blank(v):
    return v is None or v == "" or v == [] or v == {}


def _first(v):
    return v[0] if isinstance(v, list) and v else v


def _types(node):
    t = node.get("@type")
    return [t] if isinstance(t, str) else [x for x in t if isinstance(x, str)] if isinstance(t, list) else []


def check_node(node, path, issues):
    if not isinstance(node, dict):
        return
    ts = _types(node)
    if "@type" not in node:
        if path != "$":
            return
        issues.append(("error", path, "node has no @type"))
        return
    if not ts:
        issues.append(("error", path, "@type must be a string or list of strings")); return
    done = set()
    for t in ts:
        base = t if t in TYPES else ALIASES.get(t)
        if not base or base in done:
            if not base:
                issues.append(("info", path, f"type {t} is not in the built-in table; syntax only"))
            continue
        done.add(base)
        spec = TYPES[base]
        for prop in spec["required"]:
            if _blank(node.get(prop)):
                issues.append(("error", path, f"{t}: missing required property '{prop}'"))
        if spec.get("any_of") and all(_blank(node.get(p)) for p in spec["any_of"]):
            issues.append(("error", path, f"{t}: needs at least one of {', '.join(spec['any_of'])}"))
        for prop in spec["recommended"]:
            if _blank(node.get(prop)):
                issues.append(("warning", path, f"{t}: missing recommended property '{prop}'"))
        deep(base, t, node, path, issues)
    for k, v in node.items():
        if k.startswith("@"):
            continue
        if _blank(v):
            issues.append(("warning", f"{path}.{k}", "empty value"))
        if k in URL_PROPS:
            for u in (v if isinstance(v, list) else [v]):
                u = u.get("url") or u.get("@id") if isinstance(u, dict) else u
                if isinstance(u, str) and u and not re.match(r"^(https?:)?//", u):
                    issues.append(("warning", f"{path}.{k}", f"'{u[:50]}' is not an absolute URL"))
        if k in ("datePublished", "dateModified", "dateCreated") and isinstance(v, str) and not DATE_RE.match(v):
            issues.append(("warning", f"{path}.{k}", f"'{v[:30]}' is not ISO 8601"))
        if isinstance(v, dict):
            check_node(v, f"{path}.{k}", issues)
        elif isinstance(v, list):
            for i, x in enumerate(v[:20]):
                check_node(x, f"{path}.{k}[{i}]", issues)


def deep(base, t, node, path, issues):
    if base == "Article":
        h = node.get("headline")
        if isinstance(h, str) and len(h) > 110:
            issues.append(("warning", path, f"headline is {len(h)} characters; Google suggests at most 110"))
    elif base == "Product":
        for i, o in enumerate(node.get("offers") if isinstance(node.get("offers"), list) else [node.get("offers")]):
            if isinstance(o, dict):
                if _blank(o.get("price")) and not isinstance(o.get("priceSpecification"), dict) and "AggregateOffer" not in _types(o):
                    issues.append(("error", f"{path}.offers[{i}]", "Offer missing price"))
                if _blank(o.get("priceCurrency")) and not isinstance(o.get("priceSpecification"), dict):
                    issues.append(("error", f"{path}.offers[{i}]", "Offer missing priceCurrency"))
                if _blank(o.get("availability")):
                    issues.append(("warning", f"{path}.offers[{i}]", "Offer missing recommended 'availability'"))
        r = node.get("aggregateRating")
        if isinstance(r, dict):
            if _blank(r.get("ratingValue")): issues.append(("error", f"{path}.aggregateRating", "missing ratingValue"))
            if _blank(r.get("reviewCount")) and _blank(r.get("ratingCount")): issues.append(("error", f"{path}.aggregateRating", "needs reviewCount or ratingCount"))
    elif base == "FAQPage":
        me = node.get("mainEntity")
        for i, q in enumerate(me if isinstance(me, list) else [me] if me else []):
            if not isinstance(q, dict) or "Question" not in _types(q):
                issues.append(("error", f"{path}.mainEntity[{i}]", "entry must be a Question")); continue
            if _blank(q.get("name")): issues.append(("error", f"{path}.mainEntity[{i}]", "Question missing name"))
            a = _first(q.get("acceptedAnswer"))
            if not isinstance(a, dict) or _blank(a.get("text")):
                issues.append(("error", f"{path}.mainEntity[{i}]", "Question needs acceptedAnswer with text"))
    elif base == "BreadcrumbList":
        items = node.get("itemListElement")
        items = items if isinstance(items, list) else [items] if items else []
        for i, it in enumerate(items):
            if not isinstance(it, dict):
                issues.append(("error", f"{path}.itemListElement[{i}]", "entry must be a ListItem object")); continue
            if it.get("position") in (None, ""): issues.append(("error", f"{path}.itemListElement[{i}]", "ListItem missing position"))
            item = it.get("item")
            nm = it.get("name") or (item.get("name") if isinstance(item, dict) else None)
            if _blank(nm): issues.append(("error", f"{path}.itemListElement[{i}]", "ListItem missing name"))
            if _blank(item) and i != len(items) - 1: issues.append(("warning", f"{path}.itemListElement[{i}]", "ListItem missing item URL (only the last crumb may omit it)"))


def flatten(data):
    """Yield (path, node) top-level nodes, expanding lists and @graph."""
    if isinstance(data, list):
        for i, d in enumerate(data):
            for p, n in flatten(d):
                yield f"[{i}]{p[1:] if p.startswith('$') else p}", n
    elif isinstance(data, dict):
        if isinstance(data.get("@graph"), list):
            for i, n in enumerate(data["@graph"]):
                if isinstance(n, dict):
                    n = {**n, "@context": n.get("@context", data.get("@context"))}
                yield f"$@graph[{i}]", n
        else:
            yield "$", data


def validate_block(raw, index):
    out = {"index": index, "valid_json": True, "types": [], "issues": []}
    text = raw.strip()
    if text.startswith("<!--") or text.startswith("//<![CDATA["):
        text = re.sub(r"^(<!--|//<!\[CDATA\[)|(-->|//\]\]>)$", "", text).strip()
    if not text:
        out["valid_json"] = False; out["issues"].append({"severity": "error", "path": "$", "message": "empty JSON-LD block"}); return out
    try:
        data = json.loads(text)
    except json.JSONDecodeError as e:
        hint = " (trailing comma?)" if re.search(r",\s*[}\]]", text) else ""
        out["valid_json"] = False
        out["issues"].append({"severity": "error", "path": f"line {e.lineno} col {e.colno}", "message": f"JSON syntax error: {e.msg}{hint}"})
        return out
    issues = []
    nodes = list(flatten(data))
    if not nodes:
        issues.append(("error", "$", "top level must be an object, array or @graph"))
    for path, node in nodes:
        if not isinstance(node, dict):
            issues.append(("error", path, "entry is not an object")); continue
        ctx = node.get("@context", data.get("@context") if isinstance(data, dict) else None)
        if not (isinstance(ctx, str) and "schema.org" in ctx) and not (isinstance(ctx, (list, dict)) and "schema.org" in json.dumps(ctx)):
            issues.append(("error", path, "missing or non-schema.org @context (expected https://schema.org)"))
        elif isinstance(ctx, str) and ctx.startswith("http://"):
            issues.append(("info", path, "@context uses http://; https://schema.org is preferred"))
        out["types"] += _types(node)
        check_node(node, path, issues)
    seen = set()
    for sev, path, msg in issues:
        if (sev, path, msg) not in seen:
            seen.add((sev, path, msg)); out["issues"].append({"severity": sev, "path": path, "message": msg})
    out["issues"] = out["issues"][:CAP]
    return out


def validate_blocks(blocks):
    res = [validate_block(b, i) for i, b in enumerate(blocks[:20])]
    c = {"error": 0, "warning": 0, "info": 0}
    for r in res:
        for i in r["issues"]:
            c[i["severity"]] += 1
    return {"blocks_found": len(blocks), "blocks": res, "totals": c, "ok": bool(res) and c["error"] == 0,
            "note": "Checked against a small built-in table, not Google's Rich Results Test. Check the official documentation before relying on it."}


@s.tool("validate_html", "Extract every <script type=\"application/ld+json\"> block from html (or a fetched url), flag JSON syntax errors and check Organization, LocalBusiness, Product, Article, FAQPage, BreadcrumbList and WebSite against required/recommended properties.",
        {"html": {"type": "string"}, "url": {"type": "string"}})
def validate_html(html=None, url=None):
    h, _, _, _ = get_html(url, html)
    blocks = parse(h).jsonld
    if not blocks:
        return {"blocks_found": 0, "blocks": [], "ok": False, "note": "No JSON-LD blocks found (microdata/RDFa are not checked)."}
    return validate_blocks(blocks)


@s.tool("validate_jsonld", "Validate pasted JSON-LD text (one block; may be an object, array or @graph).",
        {"jsonld": {"type": "string"}}, ["jsonld"])
def validate_jsonld(jsonld):
    if not isinstance(jsonld, str) or len(jsonld) > 500000:
        raise ValueError("jsonld must be a string under 500000 characters")
    return validate_blocks([jsonld])


if __name__ == "__main__":
    s.run()
