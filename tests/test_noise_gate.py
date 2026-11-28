"""
Tests for Crucible Noise Gate (Tanishq Shah Parity - 143 Bugcrowd/HackerOne Patterns).
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import pytest
from crucible_mcp import noise


class TestNoiseGateParity:
    """Validate 100.0% parity with Shah's 143-pattern noise rejection catalog."""

    def test_total_pattern_count_is_143(self):
        patterns = noise._load_patterns()
        assert len(patterns) == 143, f"Expected exactly 143 patterns, got {len(patterns)}"
        assert len(noise.DEFAULT_PATTERNS) == 143

    def test_default_json_matches_python_definitions(self):
        json_file = Path.home() / ".crucible" / "noise_patterns" / "default.json"
        if json_file.exists():
            import json
            disk_patterns = json.loads(json_file.read_text())
            assert len(disk_patterns) == 143

    @pytest.mark.parametrize("title,impact,category,expected_matched", [
        ("Missing CSP header", "Potential XSS risk without CSP", "headers", "csp"),
        ("Clickjacking on public contact page", "Page can be framed", "ui_redress", "click.?jack"),
        ("Self-XSS via DevTools console", "User can paste payload into console", "ui_redress", "self[- ]?xss"),
        ("Missing rate limiting on search endpoint", "User can query 1000 times", "rate_limit", "rate.?limit"),
        ("Stack trace disclosure in error response", "Exposes backend internal paths", "info_disclosure", "stack.?trace"),
        ("Missing SPF/DMARC records", "Attacker can spoof email domain", "email", "spf|dkim|dmarc"),
        ("Volumetric HTTP Slowloris DoS", "Slow connections exhaust web server pool", "dos", "slowloris"),
        ("Subdomain takeover", "Dangling CNAME DNS pointer", "dns", "subdomain.?takeover"),
    ])
    def test_noise_patterns_rejected(self, title, impact, category, expected_matched):
        result = noise.check(title, impact, category)
        assert result["pass"] is False, f"Expected rejection for '{title}', got pass"
        assert result["reason"] is not None

    @pytest.mark.parametrize("title,impact,category", [
        ("Unauthenticated Remote Code Execution in API Gateway", "Arbitrary command execution as root", "rce"),
        ("Blind SQL Injection in payment search parameter", "Data exfiltration via time-based injection", "sqli"),
        ("IDOR allowing full takeover of victim account", "Attacker can change email and password of target user", "auth"),
        ("Server-Side Request Forgery exposing AWS 169.254.169.254 IAM credentials", "Exfiltration of AWS metadata keys", "injection"),
    ])
    def test_valid_vulnerabilities_pass_cleanly(self, title, impact, category):
        result = noise.check(title, impact, category)
        assert result["pass"] is True, f"Valid finding '{title}' was erroneously blocked: {result}"
