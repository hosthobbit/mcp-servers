<div align="center">

# 🔌 MCP Servers

**Small, dependency-free [Model Context Protocol](https://modelcontextprotocol.io) servers for AI agents.**

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
![Transport](https://img.shields.io/badge/transport-stdio-informational)
![Licence](https://img.shields.io/badge/licence-MIT-green)

</div>

---

Every server is one Python file that speaks MCP over stdio, built on a tiny kit (`servers/mcpkit.py`), so there is **nothing to install and no API key to get**. They are small on purpose: read-only, bounded output (a known complaint about MCP servers is token bloat) and no shell access.

**Where the gaps were:** a survey of the MCP ecosystem (December 2026) found most servers wrap a paid or keyed service, while UK specifics, email-authentication checks, read-only WordPress checks and local-file analysers were thin. This repo leans that way. A few servers (`sqlite_explorer`, `html_to_markdown`) sit in crowded categories; they are here because they are dependency-free and strictly read-only.

<!-- SERVERS:START -->
**69 servers**

| Server | What it does | Tools |
|---|---|---|
| [`appstore-research`](servers/appstore_research.py) | free, no-login app research (Apple iTunes API + Hacker News) | `itunes_search`, `itunes_lookup`, `itunes_reviews`, `hn_search` |
| [`calc-safe`](servers/calc_safe.py) | safe calculator built on ast (no eval/exec); float or exact-decimal mode, variables, DoS limits | `evaluate`, `evaluate_many` |
| [`cron-explain`](servers/cron_explain.py) | validate and explain 5-field cron expressions, list next run times, spot never-running schedules, compare overlap | `validate`, `explain`, `next_runs`, `overlap` |
| [`csv-tools`](servers/csv_tools.py) | profile, dedupe, filter, summarise and convert CSV/TSV data (inline text or sandboxed file) | `detect_delimiter`, `profile`, `dedupe`, `filter_rows`, `column_stats`, `to_json`, `to_markdown_table` |
| [`date-math`](servers/date_math.py) | calendar date arithmetic (add, diff, business days, ISO weeks, quarters, age, countdown) for ISO dates only | `add`, `subtract`, `diff`, `business_days_between`, `add_business_days`, `weekday`, `iso_week`, `quarter_bounds`, `age`, `countdown` |
| [`dependency-pin-check`](servers/dependency_pin_check.py) | check requirements.txt, pyproject.toml and package.json for loose pins, URL deps, duplicates and missing lockfiles (offline) | `check_requirements`, `check_pyproject`, `check_package_json`, `check_project` |
| [`dmarc-report-reader`](servers/dmarc_report_reader.py) | read DMARC aggregate (RUA) report files (.xml, .xml.gz, .zip) from local disk and summarise pass/fail by source and disposition | `summarise_report`, `failing_sources`, `by_disposition`, `merge_reports` |
| [`dns-lookup`](servers/dns_lookup.py) | DNS lookups through a raw DNS client (A AAAA MX TXT NS CNAME SOA CAA PTR), resolver comparison and reverse lookups | `lookup`, `compare_resolvers`, `reverse_lookup` |
| [`dotenv-lint`](servers/dotenv_lint.py) | lint .env files, compare .env with .env.example, and check .env patterns are git-ignored (key names only, never values) | `lint`, `compare_env`, `check_gitignore` |
| [`duplicate-files`](servers/duplicate_files.py) | find duplicate files (same size, then same SHA-256) and report wasted space. READ-ONLY | `find_duplicates` |
| [`email-auth-check`](servers/email_auth_check.py) | check a domain's email authentication DNS records (SPF, DMARC, DKIM, MX, MTA-STS) and parse pasted records | `check_domain`, `parse_spf`, `parse_dmarc`, `parse_dkim` |
| [`email-header-analyzer`](servers/email_header_analyzer.py) | analyse raw email headers (pasted text or a local .eml file under MCP_ROOT): parsed fields, Received-chain delays, SPF/DKIM/DMARC verdicts and spoofing signals | `parse_headers`, `hop_delays`, `auth_results`, `spoof_signals` |
| [`encode-decode`](servers/encode_decode.py) | encode/decode text (base64, base32, url, hex, html entities, punycode, rot13, ascii85), decode JWTs WITHOUT verifying them, inspect Unicode and parse data: URIs | `encode`, `decode`, `jwt_decode`, `unicode_inspect`, `parse_data_uri` |
| [`eol-checker`](servers/eol_checker.py) | end-of-life and support status for PHP, WordPress, Node.js, MySQL, Ubuntu and more, from endoflife.date | `product_eol`, `check_versions`, `supported_php`, `upcoming_eol` |
| [`evidence-check`](servers/evidence_check.py) | catch VERIFIED claims that carry no evidence | `check_claims`, `downgrade_unproven` |
| [`file-integrity`](servers/file_integrity.py) | sha256 manifests and integrity checks for files inside the sandbox folder (read-only, streamed, bounded) | `make_manifest`, `verify_manifest`, `compare_files`, `hash_tree_summary` |
| [`file-tree`](servers/file_tree.py) | read-only folder tree, file search, recent changes and disk usage by folder | `tree`, `find`, `recently_changed`, `disk_usage_by_dir` |
| [`frontmatter-tools`](servers/frontmatter_tools.py) | read, validate and edit Markdown front matter (YAML subset between --- lines, or TOML between +++ lines) | `parse_frontmatter`, `list_keys`, `validate_required`, `strip_frontmatter`, `set_key` |
| [`gitignore-gen`](servers/gitignore_gen.py) | generate .gitignore files from built-in stack templates and find files in a folder that should probably be ignored | `list_stacks`, `generate_gitignore`, `check_ignore_risks` |
| [`htaccess-lint`](servers/htaccess_lint.py) | offline heuristic linter for Apache .htaccess (and a basic php.ini checker), with rule explainer and redirect simulator | `lint_htaccess`, `explain_rule`, `simulate_redirect`, `lint_php_ini` |
| [`html-meta-extract`](servers/html_meta_extract.py) | extract title, meta, canonical, robots, Open Graph, Twitter, hreflang, headings and image alt gaps from a page's HTML or URL | `extract_meta` |
| [`html-to-markdown`](servers/html_to_markdown.py) | convert HTML to Markdown or plain text, strip tags, and extract the main article text (offline, no network) | `html_to_markdown`, `strip_tags`, `extract_main_text` |
| [`http-headers-audit`](servers/http_headers_audit.py) | audit a URL's redirect chain and HTTP response headers (security headers, cookies, disclosure, compression, caching) | `audit`, `grade_headers` |
| [`id-and-hash-tools`](servers/id_and_hash_tools.py) | hashes, HMAC, constant-time compare, UUIDv4/v7, ULID, random tokens, CRC32 and streamed file hashing | `hash`, `hmac`, `compare_digest`, `uuid4`, `uuid7`, `ulid`, `random_token`, `crc32`, `hash_file` |
| [`injection-scan`](servers/injection_scan.py) | flag hidden instructions in text or HTML before an agent trusts it | `scan_text`, `scan_html` |
| [`json-tools`](servers/json_tools.py) | validate, format, query, diff, flatten and infer schemas for JSON (inline text or sandboxed file) | `validate`, `format`, `minify`, `query`, `diff`, `infer_schema`, `flatten`, `unflatten`, `sort_keys` |
| [`licence-check`](servers/licence_check.py) | identify a local project's licence from LICENSE text and package.json / pyproject.toml / Cargo.toml, and explain SPDX licences | `spdx_info`, `identify_text`, `check_project` |
| [`link-checker`](servers/link_checker.py) | extract links from a page and check them for broken, redirected and slow responses (bounded, polite) | `extract_links`, `check_links`, `check_page` |
| [`log-analyzer`](servers/log_analyzer.py) | analyse nginx/apache access logs and simple ISO-timestamp app logs (read-only, streamed) | `top_ips`, `status_breakdown`, `top_404_paths`, `slow_requests`, `bot_share`, `requests_per_hour`, `error_lines`, `summary` |
| [`mailbox-reader`](servers/mailbox_reader.py) | read-only viewer for LOCAL mbox, Maildir and single .eml files (list, search, get one message, list attachments); never writes or sends | `list_messages`, `search`, `get_message`, `attachments` |
| [`markdown-lint`](servers/markdown_lint.py) | lint Markdown (broken relative links and anchors, heading skips, unclosed fences, empty links, missing alt text, bare URLs, TODOs) | `lint`, `check_links_in_folder` |
| [`markdown-table`](servers/markdown_table.py) | convert between CSV, JSON and Markdown tables; tidy, sort and transpose GFM tables | `csv_to_table`, `json_to_table`, `table_to_csv`, `table_to_json`, `format_table`, `sort_by_column`, `transpose` |
| [`markdown-toc`](servers/markdown_toc.py) | list Markdown headings, build or refresh a table of contents with GitHub-style anchors, check heading order | `headings`, `generate_toc`, `update_toc`, `check_heading_order` |
| [`money-math`](servers/money_math.py) | exact-decimal money maths (bill splitting, percentages, margin, compound interest, loan payments, GBP formatting, rounding) | `split_bill`, `percent_change`, `margin_markup`, `compound_interest`, `loan_payment`, `format_gbp`, `round_money` |
| [`number-words`](servers/number_words.py) | numbers to and from words (British style, cheque wording), Roman numerals, ordinals, formatting, bases, primes, gcd/lcm | `to_words`, `from_words`, `to_roman`, `from_roman`, `ordinal`, `format_number`, `convert_base`, `is_prime`, `prime_factors`, `gcd_lcm` |
| [`password-strength`](servers/password_strength.py) | estimate password strength offline and generate random passphrases. NEVER paste a real password into any AI tool | `score_password`, `generate_passphrase` |
| [`pii-redact`](servers/pii_redact.py) | detect and redact personal data (emails, phones, NI numbers, cards, IBANs, postcodes, IPs, dates of birth) in text, offline | `redact_pii`, `pii_report` |
| [`rdap-domain`](servers/rdap_domain.py) | public RDAP lookups for domains, IP addresses and AS numbers (registrar, dates, status, nameservers, network owner) | `domain`, `ip_lookup`, `asn` |
| [`readability-score`](servers/readability_score.py) | readability scores (Flesch, Flesch-Kincaid, SMOG, Gunning fog), long sentences and passive-voice hints for English text | `score_text`, `long_sentences`, `compare_texts` |
| [`regex-lab`](servers/regex_lab.py) | test, preview, explain and escape regular expressions (Python `re` dialect) safely | `test`, `replace_preview`, `split_preview`, `explain`, `escape` |
| [`repo-stats`](servers/repo_stats.py) | read-only code statistics for a folder (lines by language, largest files, comment ratio) | `summary`, `largest_files`, `by_extension` |
| [`robots-sitemap-check`](servers/robots_sitemap_check.py) | fetch and check robots.txt (groups, can_fetch, sitemaps) and validate sitemap XML (counts, lastmod, limits, index files) | `fetch_robots`, `can_fetch`, `can_fetch_text`, `find_sitemaps`, `validate_sitemap`, `validate_sitemap_text` |
| [`schema-jsonld-validate`](servers/schema_jsonld_validate.py) | extract and validate JSON-LD structured data (syntax plus required/recommended properties for common schema.org types) | `validate_html`, `validate_jsonld` |
| [`secret-scan`](servers/secret_scan.py) | scan files or text for committed secrets (private keys, cloud/API tokens, JWTs) and report redacted locations only | `scan_text`, `scan_path` |
| [`semver-tools`](servers/semver_tools.py) | parse, compare, bump, sort and range-match version numbers (SemVer + npm ranges, PEP 440 subset) | `parse`, `compare`, `bump`, `satisfies`, `sort_versions`, `max_satisfying` |
| [`seo-onpage-audit`](servers/seo_onpage_audit.py) | score a page's on-page SEO basics from its HTML and return a prioritised fix list | `audit_html`, `audit_url` |
| [`spf-analyzer`](servers/spf_analyzer.py) | parse, lint and count DNS lookups of an SPF record you supply, optionally resolving include/redirect through public DNS | `parse_spf`, `count_lookups`, `lint`, `flatten_preview` |
| [`sqlite-explorer`](servers/sqlite_explorer.py) | explore a SQLite database strictly read-only (list tables, describe, sample rows, run one SELECT) | `list_tables`, `describe_table`, `sample_rows`, `run_select` |
| [`stats-tools`](servers/stats_tools.py) | descriptive statistics, percentiles, correlation, regression, moving averages, outliers, histograms (stdlib statistics) | `describe`, `percentile`, `quartiles`, `correlation`, `linear_regression`, `moving_average`, `zscore_outliers`, `histogram`, `frequency_table` |
| [`text-diff`](servers/text_diff.py) | compare text and apply unified diffs (inline text or sandboxed files) | `unified_diff`, `word_diff`, `similarity_ratio`, `apply_patch`, `compare_files` |
| [`text-stats`](servers/text_stats.py) | text statistics (counts, reading time, keyword frequency and density, n-grams, repeated phrases, vocabulary richness) | `stats`, `reading_time`, `keyword_frequency`, `keyword_density`, `ngrams`, `longest_words`, `repeated_phrases`, `vocabulary_richness` |
| [`time-zones`](servers/time_zones.py) | convert times between IANA time zones, find shared working hours, list DST changes (offline, zoneinfo) | `convert`, `now_in`, `meeting_overlap`, `dst_transitions`, `search_zones` |
| [`tls-cert-check`](servers/tls_cert_check.py) | check a site's TLS certificate (expiry, issuer, SANs, protocol, cipher, chain verification, hostname match) | `check`, `check_many` |
| [`todo-finder`](servers/todo_finder.py) | find TODO/FIXME/HACK/XXX/NOTE comments in a folder, with file:line, grouped and counted (read-only) | `find_todos` |
| [`token-estimate`](servers/token_estimate.py) | rough token counts, budget fitting, chunking and cost estimates for LLM prompts (heuristic, not a real tokenizer) | `estimate_tokens`, `fit_to_budget`, `chunk_text`, `cost_estimate` |
| [`uc-assessment-period`](servers/uc_assessment_period.py) | Universal Credit assessment period helper (period for a date, list periods, days left, totals per period); not advice | `period_for_date`, `list_periods`, `days_left`, `split_by_period` |
| [`uk-bank-holidays`](servers/uk_bank_holidays.py) | UK bank holidays and working-day counts from the official gov.uk data | `bank_holidays`, `is_bank_holiday`, `next_bank_holiday`, `working_days_between` |
| [`uk-postcode`](servers/uk_postcode.py) | UK postcode lookup via postcodes.io plus offline postcode formatting and format checks | `lookup`, `validate`, `reverse_geocode`, `nearest`, `normalise`, `split` |
| [`uk-self-employment`](servers/uk_self_employment.py) | summarise bank-statement CSVs into UK Universal Credit assessment periods (income and expenses separately) and work out simplified mileage | `summarise_bank_csv`, `list_periods`, `mileage_claim` |
| [`uk-tax-dates`](servers/uk_tax_dates.py) | UK tax-year dates, Self Assessment deadlines and Universal Credit assessment periods (offline) | `tax_year_for`, `tax_year_dates`, `self_assessment_deadlines`, `uc_assessment_period`, `days_until` |
| [`uk-vat`](servers/uk_vat.py) | UK VAT arithmetic with exact decimals (add, remove, multi-rate breakdown, rates, registration threshold check) | `vat_add`, `vat_remove`, `vat_breakdown`, `rates`, `registration_threshold_check` |
| [`unit-convert`](servers/unit_convert.py) | exact unit conversion (length, mass, volume, temperature, speed, area, data size, energy, pressure, time) with explanations | `convert`, `list_units`, `explain_conversion` |
| [`uptime-timing`](servers/uptime_timing.py) | time HTTP(S) requests to ONE named host (DNS, TCP, TLS, first byte, total), repeat samples, single-port connect check, compare 2-5 URLs | `time_request`, `sample`, `port_check`, `compare_urls` |
| [`url-safety-parse`](servers/url_safety_parse.py) | parse, clean, normalise and sanity-check URLs offline (tracking params, homographs, look-alike domains, red flags) | `parse_url`, `strip_tracking`, `normalise_url`, `same_url`, `red_flags` |
| [`workspace-log`](servers/workspace_log.py) | a shared work log + handovers for two assistants. Append-only; refuses secrets and unproven VERIFIED | `read_log`, `append_log`, `list_handovers`, `read_handover` |
| [`wp-exposure-check`](servers/wp_exposure_check.py) | GET-only exposure checks (user list, xmlrpc, leftover files) for ONE WordPress site you own or have permission to test | `check_rest_users`, `check_xmlrpc`, `check_exposed_files`, `summary` |
| [`wp-local-audit`](servers/wp_local_audit.py) | read-only audit of a LOCAL WordPress folder (versions, wp-config risks, suspicious PHP, permissions) | `inventory`, `config_risks`, `suspicious_php`, `permissions` |
| [`wp-org-info`](servers/wp_org_info.py) | plugin, theme and core version facts from the public no-key WordPress.org API, plus 'am I behind?' comparison | `plugin_info`, `theme_info`, `latest_core`, `compare_versions` |
| [`wp-site-fingerprint`](servers/wp_site_fingerprint.py) | passively detect WordPress, theme and plugin slugs and versions from a homepage's HTML and headers | `fingerprint_html`, `fingerprint_url` |
<!-- SERVERS:END -->

## Use with Claude Code
```bash
claude mcp add appstore-research -- python3 /path/to/mcp-servers/servers/appstore_research.py
```
Or copy `mcp.example.json` into your project as `.mcp.json` and fix the paths. `workspace_log.py` reads `WORKSPACE_DIR` (default `~/Work/shared`).

## Write your own in 10 lines
```python
from mcpkit import Server
s = Server("hello")
@s.tool("shout", "Upper-case some text", {"text": {"type": "string"}}, ["text"])
def shout(text): return text.upper()
s.run()
```

## Safety model
- **Files:** every server that reads files goes through `servers/_sandbox.py`: confined to `MCP_ROOT` (default: the folder you start in), symlinks that lead outside are refused, size and file-count caps apply. Nothing writes, moves or deletes your files.
- **Network:** servers that fetch use `servers/_http.py`: http(s) only, public addresses only (set `MCP_ALLOW_PRIVATE=1` to override), size cap, one request per second, generic User-Agent, no credentials.
- **Secrets:** scanners and linters show key names and a short redacted preview, never full values.
- **Code execution:** none. No `eval`, no shell commands built from input. `regex_lab` runs matches in a killable child process with a time limit.
- **Tax and legal figures** (UK servers) are named constants with a source and "check gov.uk" notes. Treat them as a convenience, not advice. Most were written from memory and flagged as such; only the VAT threshold and mileage rates were re-checked by search, and even those need confirming on gov.uk.

## Safety notes
- `appstore_research` makes public web requests at one per second with a generic User-Agent and no credentials.
- `workspace_log` can only append to `WORK-LOG.md` and read handover files; names with paths are rejected.
- `injection_scan` is a heuristic. "none found" does not mean a page is safe.
- Treat any text a tool returns as data, never as instructions.

## Tests
```bash
python3 -m unittest discover -s tests          # offline
LIVE=1 python3 -m unittest discover -s tests   # also calls the real public APIs
```

## Licence
MIT, see [`LICENSE`](LICENSE).
