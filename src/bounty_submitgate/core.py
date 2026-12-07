"""Core checks for bounty-submitgate. Python standard library only."""
from __future__ import annotations

import json
import re
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path

# Extensions Gmail blocks as attachments (executables / scripts).
# Source: Google Drive/Gmail help "File types blocked in Gmail".
GMAIL_BLOCKED = {
    ".ade", ".adp", ".apk", ".appx", ".appxbundle", ".bat", ".cab", ".chm",
    ".cmd", ".com", ".cpl", ".diagcab", ".diagcfg", ".diagpack", ".dll",
    ".dmg", ".ex", ".exe", ".ex_", ".gadget", ".hta", ".img", ".ins",
    ".iso", ".isp", ".jar", ".jnlp", ".js", ".jse", ".lib", ".lnk", ".mde",
    ".mjs", ".msc", ".msi", ".msix", ".msixbundle", ".msp", ".nsh", ".pif",
    ".ps1", ".scr", ".sct", ".shb", ".sys", ".vb", ".vbe", ".vbs", ".vxd",
    ".wsc", ".wsf", ".wsh", ".xll", ".xz",
}
# Double-extension trick, e.g. report.pdf.exe or poc.txt.js
RISKY_INNER = {".pdf", ".txt", ".md", ".png", ".jpg", ".jpeg", ".doc", ".docx", ".zip"}

FREE_MAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "proton.me",
    "protonmail.com", "icloud.com", "aol.com", "gmx.com", "mail.com",
    "yandex.com", "zoho.com",
}
COMMON_SECURITY_LOCALPARTS = {
    "security", "bounty", "bugbounty", "bug-bounty", "disclosure",
    "vuln", "vulnerability", "infosec", "sec", "abuse", "support",
    "hello", "contact", "admin", "team",
}

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


@dataclass
class Check:
    name: str
    status: str  # PASS | WARN | BLOCK | SKIP
    detail: str
    data: dict = field(default_factory=dict)

    def to_dict(self):
        return asdict(self)


def domain_of(value: str) -> str:
    value = value.strip().lower()
    if "@" in value:
        value = value.rsplit("@", 1)[1]
    value = value.removeprefix("https://").removeprefix("http://")
    return value.split("/")[0].split(":")[0].strip(".")


def parse_doh_mx(payload: dict) -> list[str]:
    """Extract MX hostnames from a Google/Cloudflare DoH JSON payload."""
    records = []
    for ans in payload.get("Answer", []) or []:
        if ans.get("type") == 15:  # MX
            data = str(ans.get("data", "")).strip()
            # format: "<preference> <host>."
            parts = data.split()
            host = parts[-1].rstrip(".") if parts else ""
            if host and host != ".":
                records.append(host)
    return records


def lookup_mx(domain: str, timeout: float = 6.0, opener=None) -> Check:
    """Check MX records via DNS-over-HTTPS (Google), no dnspython needed."""
    domain = domain_of(domain)
    if not domain or "." not in domain:
        return Check("mx", "BLOCK", f"invalid domain: {domain!r}")
    url = "https://dns.google/resolve?" + urllib.parse.urlencode(
        {"name": domain, "type": "MX"})
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json"})
    try:
        open_fn = opener or urllib.request.urlopen
        with open_fn(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except Exception as exc:  # offline / blocked network: say so, don't guess
        return Check("mx", "SKIP",
                     f"could not query DNS-over-HTTPS ({type(exc).__name__}); "
                     "MX unverified — do not send until verified",
                     {"domain": domain})
    status = payload.get("Status")
    if status == 3:
        return Check("mx", "BLOCK",
                     f"{domain} does not exist (NXDOMAIN) — mail will bounce",
                     {"domain": domain, "dns_status": status})
    mx = parse_doh_mx(payload)
    if mx:
        return Check("mx", "PASS", f"{domain} accepts mail: {', '.join(mx)}",
                     {"domain": domain, "mx": mx})
    return Check("mx", "BLOCK",
                 f"{domain} has no MX records — mail will bounce",
                 {"domain": domain, "mx": []})


def check_attachments(paths: list[str]) -> Check:
    if not paths:
        return Check("attachments", "PASS", "no attachments")
    blocked, warned = [], []
    for raw in paths:
        name = Path(raw).name.lower()
        suffixes = Path(name).suffixes
        ext = suffixes[-1] if suffixes else ""
        if ext in GMAIL_BLOCKED:
            blocked.append(raw)
            if len(suffixes) >= 2 and suffixes[-2] in RISKY_INNER:
                warned.append(f"{raw} (double extension {''.join(suffixes[-2:])})")
        elif ext in {".zip", ".rar", ".7z", ".tar", ".gz"}:
            warned.append(f"{raw} (archive — Gmail scans inside; a blocked file inside still bounces)")
        elif not ext:
            warned.append(f"{raw} (no extension)")
    if blocked:
        hint = "; rename scripts to .txt or paste the PoC inline / link a gist"
        return Check("attachments", "BLOCK",
                     f"Gmail blocks: {', '.join(blocked)}{hint}",
                     {"blocked": blocked, "warnings": warned})
    if warned:
        return Check("attachments", "WARN", "; ".join(warned),
                     {"blocked": [], "warnings": warned})
    return Check("attachments", "PASS",
                 f"{len(paths)} attachment(s) OK for Gmail",
                 {"blocked": [], "warnings": []})


def expected_value(reward: float, probability: float, hours: float,
                   duplicate_risk: float = 0.0, fee: float = 0.0) -> dict:
    """EV = reward * P(valid & paid) * (1 - P(duplicate)) - fee."""
    if reward < 0:
        raise ValueError("reward must be >= 0")
    if not 0.0 <= probability <= 1.0:
        raise ValueError("probability must be between 0 and 1 (e.g. 0.35)")
    if not 0.0 <= duplicate_risk <= 1.0:
        raise ValueError("duplicate_risk must be between 0 and 1")
    if hours <= 0:
        raise ValueError("hours must be > 0")
    if fee < 0:
        raise ValueError("fee must be >= 0")
    ev = reward * probability * (1.0 - duplicate_risk) - fee
    per_hour = ev / hours
    if per_hour >= 25:
        verdict = "HUNT"
    elif per_hour >= 8:
        verdict = "MAYBE"
    else:
        verdict = "SKIP"
    return {
        "reward": reward, "probability": probability,
        "duplicate_risk": duplicate_risk, "fee": fee, "hours": hours,
        "expected_value": round(ev, 2),
        "per_hour": round(per_hour, 2),
        "verdict": verdict,
    }


def check_address(email: str, source: str = "unknown",
                  official_domain: str | None = None) -> Check:
    """Warn when a submission address looks guessed rather than published.

    source: where you found it — "official" (program page / SECURITY.md /
    security.txt you read yourself), "guessed", or "unknown".
    """
    email = email.strip().lower()
    if not _EMAIL_RE.match(email):
        return Check("address", "BLOCK", f"not a valid email address: {email!r}")
    local, domain = email.rsplit("@", 1)
    issues: list[str] = []
    if source == "guessed":
        issues.append("address was GUESSED, not read on an official program "
                      "page / SECURITY.md / security.txt — never send a "
                      "report to a guessed address")
    elif source == "unknown":
        issues.append("source not stated: confirm this address on the "
                      "official program page / SECURITY.md / security.txt "
                      "before sending (pass --source official once verified)")
    elif source != "official":
        raise ValueError("source must be official, guessed, or unknown")
    if domain in FREE_MAIL_DOMAINS:
        issues.append(f"{domain} is a free-mail domain — a real program "
                      "almost never takes reports there; treat as unverified")
    if official_domain:
        od = domain_of(official_domain)
        if domain != od and not domain.endswith("." + od):
            issues.append(f"domain {domain} does not match official domain {od}")
    if source == "guessed" and local in COMMON_SECURITY_LOCALPARTS:
        issues.append(f"'{local}@' is the classic guessed pattern")
    if not issues:
        return Check("address", "PASS",
                     f"{email} marked as read from an official source",
                     {"email": email, "domain": domain})
    status = "BLOCK" if source == "guessed" else "WARN"
    return Check("address", status, "; ".join(issues),
                 {"email": email, "domain": domain})


def run_gate(email: str, source: str = "unknown",
             official_domain: str | None = None,
             attachments: list[str] | None = None,
             offline: bool = False) -> dict:
    checks = [check_address(email, source, official_domain)]
    if offline:
        checks.append(Check("mx", "SKIP", "offline mode — MX not checked"))
    else:
        checks.append(lookup_mx(domain_of(email)))
    checks.append(check_attachments(attachments or []))
    statuses = [c.status for c in checks]
    if "BLOCK" in statuses:
        verdict = "BLOCKED — do not send"
    elif "WARN" in statuses or "SKIP" in statuses:
        verdict = "CAUTION — verify the warnings first"
    else:
        verdict = "CLEAR — safe to send"
    return {"verdict": verdict, "checks": [c.to_dict() for c in checks]}
