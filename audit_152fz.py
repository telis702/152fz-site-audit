#!/usr/bin/env python3
"""
152fz-site-audit — zero-dependency CLI scanner for common Russian 152-FZ risks.

Checks a target URL for:
- HTTPS availability
- Cross-border trackers, fonts & widgets (Google Fonts, GA/GTM, Meta Pixel,
  YouTube embeds, Google reCAPTCHA, Intercom, Hotjar, HubSpot, Cloudflare Turnstile)
- Presence of a Privacy Policy / personal data link
- Presence of a consent checkbox near HTML <form> blocks

Note: This is an automated technical pre-check, not legal advice.

Author: Damir Yantynov (https://damir-it.ru/about)
Web checklist: https://damir-it.ru/tools/152-fz-check
License: MIT
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

USER_AGENT = "Mozilla/5.0 (compatible; 152fz-site-audit/1.0; +https://damir-it.ru/tools/152-fz-check)"

FOREIGN_SIGNATURES: list[tuple[str, str, re.Pattern[str]]] = [
    ("Google Fonts", "high", re.compile(r"fonts\.(googleapis|gstatic)\.com", re.I)),
    ("Google Analytics", "high", re.compile(r"google-analytics\.com|gtag\s*\(", re.I)),
    ("Google Tag Manager", "high", re.compile(r"googletagmanager\.com", re.I)),
    ("Google reCAPTCHA", "high", re.compile(r"google\.com/recaptcha|gstatic\.com/recaptcha", re.I)),
    ("Meta / Facebook Pixel", "high", re.compile(r"connect\.facebook\.net|fbq\s*\(", re.I)),
    ("YouTube Embed", "medium", re.compile(r"youtube\.com/embed|youtube-nocookie\.com/embed", re.I)),
    ("Hotjar", "high", re.compile(r"static\.hotjar\.com", re.I)),
    ("Intercom", "high", re.compile(r"widget\.intercom\.io", re.I)),
    ("HubSpot", "high", re.compile(r"js\.hs-scripts\.com|js\.hsforms\.net", re.I)),
    ("Typeform", "medium", re.compile(r"embed\.typeform\.com", re.I)),
    ("Cloudflare Turnstile", "medium", re.compile(r"challenges\.cloudflare\.com/turnstile", re.I)),
]

PRIVACY_LINK_RE = re.compile(
    r'href=["\'][^"\']*(?:privacy|politika|policy|pdn|confidential|personal-data)[^"\']*["\']|'
    r"политик[аи]\s+конфиденциальност|обработк[аие]\s+персональн|152[\s\-]*фз",
    re.I,
)

FORM_RE = re.compile(r"<form\b[^>]*>(.*?)</form>", re.I | re.S)
CHECKBOX_RE = re.compile(r'type=["\']checkbox["\']', re.I)
CONSENT_WORD_RE = re.compile(r"согласи|персональн|политик|152[\s\-]*фз|privacy|consent", re.I)


def normalize_url(raw: str) -> str:
    url = raw.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url


def audit_url(raw_url: str, timeout: int = 15) -> dict[str, Any]:
    url = normalize_url(raw_url)
    parsed = urllib.parse.urlparse(url)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        final_url = resp.geturl()
        status = resp.status
        html = resp.read().decode("utf-8", errors="ignore")

    is_https = final_url.lower().startswith("https://")
    findings: list[dict[str, str]] = []

    if not is_https:
        findings.append(
            {
                "severity": "high",
                "code": "NO_HTTPS",
                "detail": f"Final URL is not HTTPS: {final_url}",
            }
        )

    foreign_hits: list[dict[str, str]] = []
    for label, severity, pat in FOREIGN_SIGNATURES:
        if pat.search(html):
            foreign_hits.append({"name": label, "severity": severity})
            findings.append(
                {
                    "severity": severity,
                    "code": "FOREIGN_RESOURCE",
                    "detail": f"Detected external resource/script: {label}",
                }
            )

    has_privacy_policy = bool(PRIVACY_LINK_RE.search(html))
    if not has_privacy_policy:
        findings.append(
            {
                "severity": "high",
                "code": "MISSING_PRIVACY_POLICY",
                "detail": "No privacy policy / 152-FZ link or mention detected in page HTML.",
            }
        )

    forms = FORM_RE.findall(html)
    forms_missing_consent = 0
    for f_html in forms:
        # Ignore trivial search bars without text/tel/email inputs
        if not re.search(r'type=["\'](?:tel|email)["\']|name=["\'](?:phone|tel|email|name|fio)["\']', f_html, re.I):
            continue
        if not (CHECKBOX_RE.search(f_html) and CONSENT_WORD_RE.search(f_html)):
            forms_missing_consent += 1

    if forms_missing_consent > 0:
        findings.append(
            {
                "severity": "medium",
                "code": "FORM_MISSING_CONSENT_CHECKBOX",
                "detail": f"{forms_missing_consent} lead/contact form(s) appear to lack a consent checkbox.",
            }
        )

    high_count = sum(1 for f in findings if f["severity"] == "high")
    med_count = sum(1 for f in findings if f["severity"] == "medium")
    verdict = "PASS" if high_count == 0 and med_count == 0 else ("WARN" if high_count == 0 else "RISK")

    return {
        "target": parsed.netloc,
        "final_url": final_url,
        "http_status": status,
        "https": is_https,
        "has_privacy_policy": has_privacy_policy,
        "forms_found": len(forms),
        "forms_missing_consent": forms_missing_consent,
        "foreign_resources": foreign_hits,
        "verdict": verdict,
        "findings": findings,
    }


def print_report(result: dict[str, Any]) -> None:
    print(f"=== 152-FZ Site Audit: {result['final_url']} ===")
    print(f"HTTP Status        : {result['http_status']}")
    print(f"HTTPS              : {'YES' if result['https'] else 'NO'}")
    print(f"Privacy Policy     : {'FOUND' if result['has_privacy_policy'] else 'MISSING'}")
    print(f"Forms Found        : {result['forms_found']} (lead forms missing consent: {result['forms_missing_consent']})")
    print(f"Foreign Resources  : {len(result['foreign_resources'])}")
    print(f"Verdict            : {result['verdict']}")
    if result["findings"]:
        print("\nFindings:")
        for item in result["findings"]:
            print(f"  [{item['severity'].upper():<6}] {item['code']}: {item['detail']}")
    else:
        print("\nNo obvious technical 152-FZ red flags detected in initial HTML.")
    print("\nInteractive checklist: https://damir-it.ru/tools/152-fz-check")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Zero-dependency technical pre-check for common Russian 152-FZ website risks."
    )
    parser.add_argument("url", help="Target website URL or domain (e.g., https://example.ru)")
    parser.add_argument("--json", action="store_true", help="Output result as JSON")
    parser.add_argument("--timeout", type=int, default=15, help="Request timeout in seconds (default: 15)")
    args = parser.parse_args()

    try:
        result = audit_url(args.url, timeout=args.timeout)
    except urllib.error.HTTPError as exc:
        print(f"HTTP error {exc.code}: {exc.reason}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"Error scanning {args.url}: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print_report(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
