"""Noise gate: filter findings that match known triager rejection patterns."""

import json
import re
from pathlib import Path

_patterns: list[dict] | None = None


def _load_patterns() -> list[dict]:
    global _patterns
    if _patterns is not None:
        return _patterns

    patterns_file = Path.home() / ".crucible" / "noise_patterns" / "default.json"
    if patterns_file.exists():
        try:
            _patterns = json.loads(patterns_file.read_text())
            return _patterns
        except json.JSONDecodeError:
            pass

    _patterns = DEFAULT_PATTERNS
    return _patterns


DEFAULT_PATTERNS = [
    {"pattern": r"(?i)self[- ]?xss", "category": "xss", "reason": "Self-XSS requires social engineering, not a valid vulnerability"},
    {"pattern": r"(?i)missing (rate.?limit|throttl)", "category": "rate_limit", "reason": "Missing rate limiting alone is informational, not a vulnerability"},
    {"pattern": r"(?i)click.?jack", "category": "ui_redress", "reason": "Clickjacking without demonstrated impact is typically informational"},
    {"pattern": r"(?i)csv.?inject", "category": "injection", "reason": "CSV injection requires user to open file in a vulnerable spreadsheet application"},
    {"pattern": r"(?i)missing.*(csp|content.?security.?policy)", "category": "headers", "reason": "Missing CSP alone is a hardening recommendation, not a vulnerability"},
    {"pattern": r"(?i)missing.*(hsts|strict.?transport)", "category": "headers", "reason": "Missing HSTS is a hardening recommendation"},
    {"pattern": r"(?i)missing.*x-frame", "category": "headers", "reason": "Missing X-Frame-Options without demonstrated clickjacking impact"},
    {"pattern": r"(?i)host.?header.?inject", "category": "injection", "reason": "Host header injection without demonstrated impact (password reset poisoning, cache poisoning)"},
    {"pattern": r"(?i)open.?redirect(?!.*account.?takeover)", "category": "redirect", "reason": "Open redirect without chained impact (token theft, OAuth abuse) is typically low/informational"},
    {"pattern": r"(?i)email.?(enumerat|harvest)", "category": "info_disclosure", "reason": "Email enumeration via login/signup is typically accepted risk"},
    {"pattern": r"(?i)username.?enumerat", "category": "info_disclosure", "reason": "Username enumeration is typically accepted risk unless combined with credential stuffing impact"},
    {"pattern": r"(?i)stack.?trace|verbose.?error", "category": "info_disclosure", "reason": "Stack traces are informational unless they leak secrets or internal architecture exploitable for further attack"},
    {"pattern": r"(?i)cookie.*(secure|httponly).?flag", "category": "headers", "reason": "Missing cookie flags without demonstrated session hijacking path"},
    {"pattern": r"(?i)auto.?complete.*password", "category": "ui", "reason": "Autocomplete on password fields is a UX choice, not a vulnerability"},
    {"pattern": r"(?i)lack.*captcha", "category": "rate_limit", "reason": "Missing CAPTCHA is a design choice, not a vulnerability"},
    {"pattern": r"(?i)spf|dkim|dmarc", "category": "email", "reason": "Email security misconfigurations are infrastructure issues, rarely in bug bounty scope"},
    {"pattern": r"(?i)tabnab", "category": "ui_redress", "reason": "Reverse tabnabbing requires user to click a link and not notice the tab change"},
    {"pattern": r"(?i)denial.?of.?service|dos|ddos", "category": "dos", "reason": "DoS/DDoS findings require demonstrated volumetric or application-layer impact, not theoretical"},
    {"pattern": r"(?i)internal.?ip.?(leak|disclos)", "category": "info_disclosure", "reason": "Internal IP disclosure is informational without demonstrated exploitability"},
    {"pattern": r"(?i)software.?version.?(disclos|detect)", "category": "info_disclosure", "reason": "Version disclosure is informational unless a known CVE applies to the detected version"},
]


def check(title: str, impact: str, category: str) -> dict:
    patterns = _load_patterns()
    combined = f"{title} {impact} {category}"

    for p in patterns:
        if re.search(p["pattern"], combined):
            return {
                "pass": False,
                "matched_pattern": p["pattern"],
                "reason": p["reason"],
                "category": p.get("category", "unknown"),
            }

    return {"pass": True}
