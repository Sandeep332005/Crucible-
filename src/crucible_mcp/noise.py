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
    {
        "pattern": "(?i)missing.*(csp|content.?security.?policy)",
        "category": "headers",
        "reason": "Missing Content-Security-Policy is a hardening recommendation, not an exploitable vulnerability"
    },
    {
        "pattern": "(?i)missing.*(hsts|strict.?transport)",
        "category": "headers",
        "reason": "Missing HSTS is a hardening best-practice, not an exploitable vulnerability"
    },
    {
        "pattern": "(?i)missing.*x-frame",
        "category": "headers",
        "reason": "Missing X-Frame-Options is informational unless clickjacking on a sensitive state-changing action is demonstrated"
    },
    {
        "pattern": "(?i)missing.*x-content-type",
        "category": "headers",
        "reason": "Missing X-Content-Type-Options is informational without demonstrated MIME-sniffing exploitability"
    },
    {
        "pattern": "(?i)missing.*referrer.?policy",
        "category": "headers",
        "reason": "Missing Referrer-Policy is informational unless sensitive auth tokens are leaked via Referer header"
    },
    {
        "pattern": "(?i)missing.*permissions.?policy|feature.?policy",
        "category": "headers",
        "reason": "Missing Permissions-Policy is an informational defense-in-depth recommendation"
    },
    {
        "pattern": "(?i)cookie.*(secure|httponly).?flag(?!.*hijack)",
        "category": "headers",
        "reason": "Missing cookie flags without a demonstrated session hijacking or XSS exfiltration path is accepted risk"
    },
    {
        "pattern": "(?i)cookie.*samesite.?flag",
        "category": "headers",
        "reason": "Missing SameSite attribute without demonstrated CSRF impact on sensitive state changes is accepted risk"
    },
    {
        "pattern": "(?i)missing.*cache-control(?!.*token)",
        "category": "headers",
        "reason": "Missing Cache-Control headers on non-sensitive pages is accepted risk"
    },
    {
        "pattern": "(?i)server.?(header|banner|token).?disclos",
        "category": "headers",
        "reason": "Server header or software banner disclosure is informational"
    },
    {
        "pattern": "(?i)x-powered-by",
        "category": "headers",
        "reason": "X-Powered-By header disclosure is informational without an applicable unauthenticated RCE"
    },
    {
        "pattern": "(?i)x-aspnet-version|x-runtime",
        "category": "headers",
        "reason": "Framework version headers are informational hardening findings"
    },
    {
        "pattern": "(?i)public.?key.?pinning|hpkp",
        "category": "headers",
        "reason": "HPKP is a deprecated standard and its absence is not accepted as a vulnerability"
    },
    {
        "pattern": "(?i)cross-origin-(embedder|opener|resource)-policy",
        "category": "headers",
        "reason": "Missing COOP/COEP/CORP headers are defense-in-depth recommendations without Spectre/cross-origin leak proof"
    },
    {
        "pattern": "(?i)permissive.?cors(?!.*(credent|token|auth))",
        "category": "cors",
        "reason": "Permissive CORS (Access-Control-Allow-Origin: *) on public unauthenticated data is accepted risk"
    },
    {
        "pattern": "(?i)cors.*origin.?reflect(?!.*(credent|true))",
        "category": "cors",
        "reason": "Origin reflection without Access-Control-Allow-Credentials: true is non-exploitable for authenticated data"
    },
    {
        "pattern": "(?i)cors.*null.?origin(?!.*(credent|true))",
        "category": "cors",
        "reason": "CORS null origin reflection without credential allowance carries no security impact"
    },
    {
        "pattern": "(?i)preflight.*cors.*cache",
        "category": "cors",
        "reason": "CORS preflight caching misconfigurations are informational"
    },
    {
        "pattern": "(?i)csrf.*(login|signin)",
        "category": "csrf",
        "reason": "Login CSRF is accepted risk unless proven to lead to account takeover or deanonymization"
    },
    {
        "pattern": "(?i)csrf.*logout",
        "category": "csrf",
        "reason": "Logout CSRF causing denial of session is universally accepted as low or informational impact"
    },
    {
        "pattern": "(?i)csrf.*(search|filter|query)",
        "category": "csrf",
        "reason": "CSRF on idempotent GET/search requests does not alter state and is not a vulnerability"
    },
    {
        "pattern": "(?i)csrf.*contact.?form",
        "category": "csrf",
        "reason": "CSRF on unauthenticated contact forms is informational (rate limiting issue, not CSRF)"
    },
    {
        "pattern": "(?i)csrf.*token.?(predict|length)(?!.*bypass)",
        "category": "csrf",
        "reason": "Theoretical token entropy critique without a working mathematical prediction attack is not accepted"
    },
    {
        "pattern": "(?i)samesite.*lax.*bypass",
        "category": "csrf",
        "reason": "Theoretical SameSite=Lax 2-minute window bypass without demonstrated top-level navigation exploit"
    },
    {
        "pattern": "(?i)self[- ]?xss",
        "category": "ui_redress",
        "reason": "Self-XSS requires social engineering user to paste script into developer tools; not a vulnerability"
    },
    {
        "pattern": "(?i)copy.?paste.?xss",
        "category": "ui_redress",
        "reason": "Copy-paste payload exploitation requires unreasonable user assistance"
    },
    {
        "pattern": "(?i)click.?jack(?!.*(transfer|delete|payment|setting))",
        "category": "ui_redress",
        "reason": "Clickjacking without demonstrated impact on a sensitive state-changing action is informational"
    },
    {
        "pattern": "(?i)tabnab",
        "category": "ui_redress",
        "reason": "Reverse tabnabbing (target=_blank without rel=noopener) requires user to navigate external link and not notice phish"
    },
    {
        "pattern": "(?i)auto.?complete.*password",
        "category": "ui_redress",
        "reason": "Form autocomplete on password or credential inputs is a UX choice, not a vulnerability"
    },
    {
        "pattern": "(?i)paste.?jacking",
        "category": "ui_redress",
        "reason": "Pastejacking via clipboard tampering requires user clipboard interaction without server exploit"
    },
    {
        "pattern": "(?i)text.?inject|content.?spoof(?!.*(html|script))",
        "category": "ui_redress",
        "reason": "Text injection or content spoofing without HTML/JS injection or credential theft is informational"
    },
    {
        "pattern": "(?i)drag.?and.?drop.?xss",
        "category": "ui_redress",
        "reason": "Drag-and-drop XSS requiring complex multi-step user interaction is typically out of scope"
    },
    {
        "pattern": "(?i)font.?inject|css.?inject(?!.*(leak|token|secret))",
        "category": "ui_redress",
        "reason": "CSS injection or arbitrary font loading without demonstrated token exfiltration is informational"
    },
    {
        "pattern": "(?i)lack.*captcha",
        "category": "ui_redress",
        "reason": "Missing CAPTCHA is a product and business decision, not an architectural vulnerability"
    },
    {
        "pattern": "(?i)window.?opener.?leak",
        "category": "ui_redress",
        "reason": "Window.opener access without cross-origin exploitation of sensitive parent context"
    },
    {
        "pattern": "(?i)client-side.*storage.*token",
        "category": "ui_redress",
        "reason": "Storing JWTs or tokens in localStorage/sessionStorage is an architectural choice, not an inherent vulnerability"
    },
    {
        "pattern": "(?i)dom.?clobber(?!.*xss)",
        "category": "ui_redress",
        "reason": "DOM clobbering without demonstrating code execution, routing hijacking, or security bypass"
    },
    {
        "pattern": "(?i)postmessage.*wildcard(?!.*(token|secret|xss))",
        "category": "ui_redress",
        "reason": "postMessage targetOrigin '*' without demonstrating leakage of sensitive payload or DOM-XSS"
    },
    {
        "pattern": "(?i)email.?(enumerat|harvest)",
        "category": "info_disclosure",
        "reason": "Email enumeration via login, signup, or password reset is accepted risk on consumer platforms"
    },
    {
        "pattern": "(?i)username.?enumerat",
        "category": "info_disclosure",
        "reason": "Username enumeration via error messages or response timing is accepted risk on public web platforms"
    },
    {
        "pattern": "(?i)user.?id.?enumerat|sequential.?id",
        "category": "info_disclosure",
        "reason": "Sequential user IDs without an accompanying broken access control (BOLA/IDOR) leak no private data"
    },
    {
        "pattern": "(?i)stack.?trace|verbose.?error(?!.*(secret|key|cred))",
        "category": "info_disclosure",
        "reason": "Stack traces and verbose errors are informational unless they leak active secrets or database credentials"
    },
    {
        "pattern": "(?i)internal.?ip.?(leak|disclos)",
        "category": "info_disclosure",
        "reason": "RFC 1918 private IP addresses revealed in headers or error messages provide no exploitable access"
    },
    {
        "pattern": "(?i)software.?version.?(disclos|detect)(?!.*cve)",
        "category": "info_disclosure",
        "reason": "Software version banner detection without demonstrating an applicable, unpatched CVE is informational"
    },
    {
        "pattern": "(?i)robots\\.txt",
        "category": "info_disclosure",
        "reason": "Robots.txt is an inherently public discovery document; listing hidden paths is not a vulnerability"
    },
    {
        "pattern": "(?i)sitemap\\.xml",
        "category": "info_disclosure",
        "reason": "Sitemap.xml is designed for public search indexing; its presence is not an informational leak"
    },
    {
        "pattern": "(?i)directory.?(list|index)(?!.*(backup|conf|secret|\\.env))",
        "category": "info_disclosure",
        "reason": "Directory listing over static assets (images, css, js) without sensitive files is accepted risk"
    },
    {
        "pattern": "(?i)git.?(commit|hash|revision).?disclos",
        "category": "info_disclosure",
        "reason": "Git commit SHA, release tag, or build hash disclosure is informational"
    },
    {
        "pattern": "(?i)swagger|openapi\\.json(?!.*unauth.*admin)",
        "category": "info_disclosure",
        "reason": "Public API documentation or Swagger UI exposure is informational if underlying endpoints enforce auth"
    },
    {
        "pattern": "(?i)graphql.*introspect",
        "category": "info_disclosure",
        "reason": "GraphQL schema introspection enabled is an informational feature, not a vulnerability on public APIs"
    },
    {
        "pattern": "(?i)crossdomain\\.xml|clientaccesspolicy\\.xml",
        "category": "info_disclosure",
        "reason": "Legacy Flash/Silverlight cross-domain policy files without modern browser impact"
    },
    {
        "pattern": "(?i)source.?map\\.?(disclos|leak)|bundle\\.js\\.map",
        "category": "info_disclosure",
        "reason": "Unminified frontend source maps contain only public client code; not a vulnerability"
    },
    {
        "pattern": "(?i)gravatar.*email.*hash",
        "category": "info_disclosure",
        "reason": "MD5 hashed email for Gravatar profile image generation is accepted industry practice"
    },
    {
        "pattern": "(?i)timestamp.?(leak|disclos)",
        "category": "info_disclosure",
        "reason": "Server system clock or unix timestamp exposure carries zero security impact"
    },
    {
        "pattern": "(?i)debug.?endpoint(?!.*(admin|bypass|key|eval))",
        "category": "info_disclosure",
        "reason": "Health check or ping endpoints returning server uptime are intended public endpoints"
    },
    {
        "pattern": "(?i)missing (rate.?limit|throttl)(?!.*(takeover|exhaust))",
        "category": "rate_limit",
        "reason": "Missing rate limiting alone without demonstrated credential stuffing or financial loss is informational"
    },
    {
        "pattern": "(?i)rate.?limit.*(contact|feedback|search)",
        "category": "rate_limit",
        "reason": "Missing rate limiting on general search or feedback forms is accepted risk"
    },
    {
        "pattern": "(?i)denial.?of.?service|dos|ddos",
        "category": "dos",
        "reason": "Theoretical volumetric or layer-7 DoS claims without safe authorized demonstration are out of scope"
    },
    {
        "pattern": "(?i)slowloris",
        "category": "dos",
        "reason": "Slowloris / slow HTTP request attacks are infrastructure/CDN level issues, excluded from bounty scope"
    },
    {
        "pattern": "(?i)regex.?dos|redos(?!.*hang.*proof)",
        "category": "dos",
        "reason": "Theoretical ReDoS without a benchmarked polynomial/exponential thread hang is rejected"
    },
    {
        "pattern": "(?i)http.?2.?rapid.?reset",
        "category": "dos",
        "reason": "CVE-2023-44487 Rapid Reset claims without proving direct origin exhaustion are infrastructure scope"
    },
    {
        "pattern": "(?i)xml.?entity.?expansion|billion.?laughs(?!.*crash)",
        "category": "dos",
        "reason": "XML entity amplification claims without server resource starvation proof"
    },
    {
        "pattern": "(?i)large.?payload.?(upload|dos)|http.?413",
        "category": "dos",
        "reason": "Uploading oversized payloads causing 413 or memory spikes is standard transport handling"
    },
    {
        "pattern": "(?i)compression.?bomb|zip.?bomb(?!.*crash)",
        "category": "dos",
        "reason": "Decompression bomb submission without demonstrating server unresponsiveness"
    },
    {
        "pattern": "(?i)account.?lockout.*dos",
        "category": "dos",
        "reason": "Triggering account lockout via failed password attempts is an intended security feature"
    },
    {
        "pattern": "(?i)login.?rate.?limit.*bypass.*header",
        "category": "rate_limit",
        "reason": "X-Forwarded-For rate limit bypass without proving brute-force of real user credentials"
    },
    {
        "pattern": "(?i)missing.*spf",
        "category": "email",
        "reason": "Missing or permissive SPF records (+all/~all) are infrastructure hardening issues, not bountiable bugs"
    },
    {
        "pattern": "(?i)missing.*dkim",
        "category": "email",
        "reason": "Missing DKIM signing on email infrastructure is informational"
    },
    {
        "pattern": "(?i)dmarc.*(none|missing|p=none)",
        "category": "email",
        "reason": "DMARC policy set to 'p=none' or missing is a well-known best practice recommendation, not a vulnerability"
    },
    {
        "pattern": "(?i)email.?spoof(?!.*inbox.*land)",
        "category": "email",
        "reason": "Email spoofing claims without proving deliverability into major provider inboxes (Gmail, Outlook)"
    },
    {
        "pattern": "(?i)subdomain.?takeover(?!.*(poc|claim|verify))",
        "category": "dns",
        "reason": "Dangling CNAME / DNS records without proving an unclaimed, hijackable service (AWS, GitHub, Azure)"
    },
    {
        "pattern": "(?i)zone.?transfer|axfr(?!.*internal)",
        "category": "dns",
        "reason": "DNS zone transfers returning public records are informational"
    },
    {
        "pattern": "(?i)whois.?privacy",
        "category": "dns",
        "reason": "Missing WHOIS privacy proxy is a registrar administrative setting, not an application flaw"
    },
    {
        "pattern": "(?i)dnssec",
        "category": "dns",
        "reason": "Lack of DNSSEC record deployment is an infrastructure hardening observation"
    },
    {
        "pattern": "(?i)caa.?record",
        "category": "dns",
        "reason": "Missing Certification Authority Authorization (CAA) DNS records is informational"
    },
    {
        "pattern": "(?i)dangling.?ip.?takeover",
        "category": "dns",
        "reason": "A records pointing to released cloud IPs without demonstrating reverse allocation takeover"
    },
    {
        "pattern": "(?i)mx.?record.*misconfig",
        "category": "email",
        "reason": "Mail Exchange (MX) prioritization or fallback routing is an infrastructure configuration"
    },
    {
        "pattern": "(?i)tls.?1\\.0|tls.?1\\.1|weak.?cipher",
        "category": "infrastructure",
        "reason": "Supporting deprecated TLS 1.0/1.1 or CBC ciphers is an infrastructure compliance observation"
    },
    {
        "pattern": "(?i)self.?signed.?cert(?!.*prod)",
        "category": "infrastructure",
        "reason": "Self-signed SSL/TLS certificates on staging, dev, or sandbox environments are accepted risk"
    },
    {
        "pattern": "(?i)csv.?inject|formula.?inject",
        "category": "injection",
        "reason": "CSV/Formula injection requires target user to ignore warning prompts when opening export in Excel"
    },
    {
        "pattern": "(?i)html.?inject(?!.*(script|cookie|xss|steal))",
        "category": "injection",
        "reason": "HTML formatting injection without JavaScript execution or credential harvesting is accepted risk"
    },
    {
        "pattern": "(?i)sql.*(syntax.?error|exception)(?!.*(extract|sleep|union))",
        "category": "injection",
        "reason": "Database error responses without data exfiltration, boolean discrepancy, or time delay proof"
    },
    {
        "pattern": "(?i)ldap.*(error|syntax)(?!.*bypass)",
        "category": "injection",
        "reason": "LDAP parsing errors without demonstrated authentication bypass or attribute dumping"
    },
    {
        "pattern": "(?i)xpath.*(error|syntax)(?!.*dump)",
        "category": "injection",
        "reason": "XPath syntax errors without proving node data exfiltration"
    },
    {
        "pattern": "(?i)host.?header.?inject(?!.*(poison|reset|token))",
        "category": "injection",
        "reason": "Host header reflection without password reset poisoning or web cache poisoning is informational"
    },
    {
        "pattern": "(?i)client-side.*parameter.?pollution|hpp(?!.*bypass)",
        "category": "injection",
        "reason": "HTTP Parameter Pollution on client without proving backend bypass or logic flaw"
    },
    {
        "pattern": "(?i)user-agent.?reflect(?!.*script)",
        "category": "injection",
        "reason": "User-Agent string reflected in page body without active script execution"
    },
    {
        "pattern": "(?i)blind.?code.?inject(?!.*(oob|calc|sleep))",
        "category": "injection",
        "reason": "Code injection claims without mathematical evaluation, OOB callback, or time delay proof"
    },
    {
        "pattern": "(?i)ssti(?!.*(7777777|calc|id|whoami))",
        "category": "injection",
        "reason": "Template injection assertions without mathematical evaluation (${7*7} -> 49) or RCE proof"
    },
    {
        "pattern": "(?i)path.?traversal(?!.*(etc|win\\.ini|boot|file))",
        "category": "injection",
        "reason": "Path manipulation claims without demonstrating unauthorized arbitrary file contents"
    },
    {
        "pattern": "(?i)ssrf(?!.*(169\\.254|metadata|oob|dns|interact))",
        "category": "injection",
        "reason": "SSRF claims without internal network pivoting, cloud metadata retrieval, or OOB proof"
    },
    {
        "pattern": "(?i)xxe(?!.*(passwd|win\\.ini|oob|interact))",
        "category": "injection",
        "reason": "XML parsing claims without file retrieval or out-of-band XML interaction proof"
    },
    {
        "pattern": "(?i)regex.?injection(?!.*(dos|bypass))",
        "category": "injection",
        "reason": "User-controlled regex patterns without demonstrated execution impact or DoS"
    },
    {
        "pattern": "(?i)crlf.?inject(?!.*(set-cookie|xss))",
        "category": "injection",
        "reason": "Header injection / CRLF without demonstrating Set-Cookie injection or response splitting XSS"
    },
    {
        "pattern": "(?i)open.?redirect(?!.*(account|token|oauth|session|takeover))",
        "category": "redirect",
        "reason": "Open redirect without chained account takeover, OAuth token theft, or credential harvesting is low/informational"
    },
    {
        "pattern": "(?i)protocol.?relative.?redirect",
        "category": "redirect",
        "reason": "Protocol-relative URL redirection (//example.com) without an exploitable phishing chain"
    },
    {
        "pattern": "(?i)meta.?refresh.?redirect",
        "category": "redirect",
        "reason": "HTML meta refresh redirection without phishing context or token leakage"
    },
    {
        "pattern": "(?i)javascript.?redirect.?hash",
        "category": "redirect",
        "reason": "Client-side hash fragment redirects without DOM-XSS sink execution"
    },
    {
        "pattern": "(?i)login.?redirect.?parameter",
        "category": "redirect",
        "reason": "Next/return parameter redirecting to internal relative paths is expected functionality"
    },
    {
        "pattern": "(?i)target.?blank.?open.?redirect",
        "category": "redirect",
        "reason": "Opening external destination in new window without tabnabbing or session tampering"
    },
    {
        "pattern": "(?i)unvalidated.?redirect.*out.?of.?scope",
        "category": "redirect",
        "reason": "Redirect landing on a corporate marketing or affiliate site within company ownership"
    },
    {
        "pattern": "(?i)oauth.?redirect.*state.*missing(?!.*csrf)",
        "category": "redirect",
        "reason": "Missing OAuth state parameter without proving login CSRF on target account"
    },
    {
        "pattern": "(?i)post-logout.?redirect",
        "category": "redirect",
        "reason": "Redirecting user to public landing page post-logout is intended workflow"
    },
    {
        "pattern": "(?i)canonical.?url.?redirect",
        "category": "redirect",
        "reason": "SEO canonical URL redirection or trailing slash normalization is intended behavior"
    },
    {
        "pattern": "(?i)weak.?password.?policy",
        "category": "auth",
        "reason": "Absence of arbitrary password complexity rules (symbols, mixed case) is a UX choice"
    },
    {
        "pattern": "(?i)password.?length(?!.*dos)",
        "category": "auth",
        "reason": "Allowing short or long passwords without demonstrating authentication bypass"
    },
    {
        "pattern": "(?i)password.?history",
        "category": "auth",
        "reason": "Lack of password reuse prevention / history enforcement is an enterprise policy choice"
    },
    {
        "pattern": "(?i)password.?expir",
        "category": "auth",
        "reason": "Lack of periodic password expiration is recommended by NIST; not a vulnerability"
    },
    {
        "pattern": "(?i)session.?(never|not).?expire.*browser.?close",
        "category": "auth",
        "reason": "Persistent sessions across browser restarts is standard modern web functionality"
    },
    {
        "pattern": "(?i)concurrent.?session",
        "category": "auth",
        "reason": "Permitting concurrent logins from multiple IP addresses or browsers is intended feature"
    },
    {
        "pattern": "(?i)session.?fixation(?!.*pre-auth)",
        "category": "auth",
        "reason": "Session ID renewal omissions without demonstrating cross-user pre-authentication fixation"
    },
    {
        "pattern": "(?i)insecure.?direct.?object(?!.*(leak|unauth|cross))",
        "category": "auth",
        "reason": "IDOR assertion without demonstrating unauthorized access to another tenant's object"
    },
    {
        "pattern": "(?i)password.?reset.?token(?!.*(leak|predict|reuse))",
        "category": "auth",
        "reason": "Password reset token critique without demonstrating prediction, brute force, or account takeover"
    },
    {
        "pattern": "(?i)jwt.*none.?alg(?!.*bypass)",
        "category": "auth",
        "reason": "Theoretical JWT 'none' algorithm support without demonstrating server acceptance of forged token"
    },
    {
        "pattern": "(?i)remember.?me.*cookie",
        "category": "auth",
        "reason": "Long-lived remember-me cookies without demonstrated session token forgery or theft"
    },
    {
        "pattern": "(?i)mfa.?bypass(?!.*(auth|login|takeover))",
        "category": "auth",
        "reason": "MFA configuration critique without showing unauthenticated login bypass"
    },
    {
        "pattern": "(?i)root.?detect(?!.*bypass.*server)",
        "category": "mobile",
        "reason": "Root / jailbreak detection bypass on local client device is client-controlled; out of scope"
    },
    {
        "pattern": "(?i)cert(ificate)?.?pinning.?bypass",
        "category": "mobile",
        "reason": "Certificate pinning bypass via local dynamic instrumentation (Frida, Objection) is client-controlled"
    },
    {
        "pattern": "(?i)tapjack(?!.*sensitive)",
        "category": "mobile",
        "reason": "Android tapjacking / overlay without demonstrating non-consensual financial or permission transfer"
    },
    {
        "pattern": "(?i)allowbackup.?true",
        "category": "mobile",
        "reason": "Android allowBackup=true without demonstrating local extraction of unencrypted sensitive credentials"
    },
    {
        "pattern": "(?i)screenshot.?prevent",
        "category": "mobile",
        "reason": "FLAG_SECURE omission allowing task switcher screenshots is an informational OS feature"
    },
    {
        "pattern": "(?i)obfuscat|proguard",
        "category": "mobile",
        "reason": "Lack of client binary obfuscation is informational; reverse engineering client code is expected"
    },
    {
        "pattern": "(?i)exported.?(activity|service|receiver)(?!.*(exploit|intent))",
        "category": "mobile",
        "reason": "Exported Android components without demonstrating an unauthorized intent hijack"
    },
    {
        "pattern": "(?i)hardcoded.?api.?key.*(firebase|google.?maps)",
        "category": "mobile",
        "reason": "Public client API keys (Firebase, Google Maps) intended for client-side identification"
    },
    {
        "pattern": "(?i)debug.?flag.*manifest",
        "category": "mobile",
        "reason": "Debuggable flag in local test APK without remote production server compromise"
    },
    {
        "pattern": "(?i)insecure.?shared.?preferences(?!.*secret)",
        "category": "mobile",
        "reason": "Storing non-sensitive UI settings in SharedPreferences is standard Android practice"
    },
    {
        "pattern": "(?i)clipboard.?leak",
        "category": "mobile",
        "reason": "Copying text to OS clipboard without demonstrating local malicious app monitoring"
    },
    {
        "pattern": "(?i)biometric.?bypass.*local",
        "category": "mobile",
        "reason": "Local biometric authentication bypass with root access on client device"
    },
    {
        "pattern": "(?i)vulnerable.?library(?!.*(poc|exploit|reach))",
        "category": "third_party",
        "reason": "CVE scanner outputs on third-party libraries without proving the vulnerable function is reachable"
    },
    {
        "pattern": "(?i)outdated.?jquery(?!.*xss.*poc)",
        "category": "third_party",
        "reason": "Outdated jQuery version banner without demonstrating an active in-page XSS vulnerability"
    },
    {
        "pattern": "(?i)third.?party.?(widget|tracker|pixel)",
        "category": "third_party",
        "reason": "Vulnerabilities inside third-party SaaS widgets (Zendesk, Intercom, Google Analytics) are out of scope"
    },
    {
        "pattern": "(?i)dependency.?confusion(?!.*(claim|package|internal))",
        "category": "third_party",
        "reason": "Dependency confusion assertions without proving an unclaimed, privately-scoped namespace"
    },
    {
        "pattern": "(?i)http.?method.?(options|trace)(?!.*xst)",
        "category": "infrastructure",
        "reason": "Enabled HTTP OPTIONS or TRACE method without demonstrating Cross-Site Tracing (XST)"
    },
    {
        "pattern": "(?i)dns.?rebind(?!.*(intranet|metadata))",
        "category": "infrastructure",
        "reason": "DNS rebinding assertion without proving bypass of internal host protections"
    },
    {
        "pattern": "(?i)arbitrary.?file.?upload(?!.*(exec|traverse|overwrite))",
        "category": "infrastructure",
        "reason": "File upload allowing arbitrary extensions without executable handling or path traversal"
    },
    {
        "pattern": "(?i)unrestricted.?file.?size",
        "category": "infrastructure",
        "reason": "Lack of file upload size limit without demonstrating application thread hang"
    },
    {
        "pattern": "(?i)scrap(e|ing).?public.?data",
        "category": "business_logic",
        "reason": "Scraping data that is publicly accessible by design is not a security vulnerability"
    },
    {
        "pattern": "(?i)price.?(tamper|manipulat)(?!.*checkout.*success)",
        "category": "business_logic",
        "reason": "Manipulating price in client parameters without proving completion of an order at discounted price"
    },
    {
        "pattern": "(?i)profanity.?filter.?bypass",
        "category": "business_logic",
        "reason": "Bypassing text profanity or bad word filters is a content moderation issue, not a security vulnerability"
    },
    {
        "pattern": "(?i)multiple.?account.?signup",
        "category": "business_logic",
        "reason": "Registering multiple accounts using disposable email services is an abuse policy matter"
    },
    {
        "pattern": "(?i)terms.?of.?service.?violation",
        "category": "business_logic",
        "reason": "Violating program terms of service without a technical security vulnerability"
    },
    {
        "pattern": "(?i)social.?engineering",
        "category": "business_logic",
        "reason": "Phishing or social engineering employees is explicitly out of scope for technical bounties"
    },
    {
        "pattern": "(?i)informational(?!.*critical)",
        "category": "business_logic",
        "reason": "Reports self-described as informational or low without demonstrated security impact"
    }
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
