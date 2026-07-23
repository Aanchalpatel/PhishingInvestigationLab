"""Parse raw .eml files into structured headers and SPF/DKIM/DMARC verdicts."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser
from email.message import EmailMessage
from email.utils import getaddresses, parseaddr
from pathlib import Path

_AUTH_RESULT_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)


@dataclass
class AuthResults:
    """SPF/DKIM/DMARC verdicts pulled from the Authentication-Results header."""

    spf: str | None = None
    dkim: str | None = None
    dmarc: str | None = None
    raw: str | None = None

    @property
    def fully_authenticated(self) -> bool:
        return self.spf == "pass" and self.dkim == "pass" and self.dmarc == "pass"


@dataclass
class HeaderAnomaly:
    """A single suspicious signal found while inspecting headers."""

    kind: str
    detail: str
    severity: str = "medium"  # low | medium | high


@dataclass
class ParsedEmail:
    subject: str | None
    from_addr: str | None
    from_display_name: str | None
    reply_to_addr: str | None
    return_path_addr: str | None
    to_addrs: list[str] = field(default_factory=list)
    date: str | None = None
    message_id: str | None = None
    received_chain: list[str] = field(default_factory=list)
    auth_results: AuthResults = field(default_factory=AuthResults)
    anomalies: list[HeaderAnomaly] = field(default_factory=list)


def load_eml(path: str | Path) -> EmailMessage:
    """Read a raw .eml file from disk and parse it into an EmailMessage."""
    data = Path(path).read_bytes()
    return parse_eml_bytes(data)


def parse_eml_bytes(data: bytes) -> EmailMessage:
    return BytesParser(policy=policy.default).parsebytes(data)


def parse_auth_results(msg: EmailMessage) -> AuthResults:
    """Extract spf/dkim/dmarc verdicts from the Authentication-Results header.

    Gateways append this header; when multiple hops add one, we use the first
    (nearest, i.e. most-recently-added) occurrence as it reflects the last
    filtering hop before delivery.
    """
    raw = msg.get("Authentication-Results")
    if not raw:
        return AuthResults()

    verdicts: dict[str, str] = {}
    for mech, result in _AUTH_RESULT_RE.findall(raw):
        mech = mech.lower()
        if mech not in verdicts:
            verdicts[mech] = result.lower()

    return AuthResults(
        spf=verdicts.get("spf"),
        dkim=verdicts.get("dkim"),
        dmarc=verdicts.get("dmarc"),
        raw=raw,
    )


def _extract_received_chain(msg: EmailMessage) -> list[str]:
    return [str(v) for v in msg.get_all("Received", [])]


def detect_anomalies(
    from_display_name: str | None,
    from_addr: str | None,
    reply_to_addr: str | None,
    return_path_addr: str | None,
    auth: AuthResults,
) -> list[HeaderAnomaly]:
    """Flag common phishing header indicators.

    These are the same signals a SOC analyst checks by eye in an email
    header dump: From/Reply-To mismatch, From/Return-Path mismatch, a
    display name impersonating a different domain than the actual address,
    and any auth mechanism that failed or is missing.
    """
    findings: list[HeaderAnomaly] = []

    from_domain = from_addr.split("@")[-1].lower() if from_addr and "@" in from_addr else None
    reply_domain = (
        reply_to_addr.split("@")[-1].lower() if reply_to_addr and "@" in reply_to_addr else None
    )
    return_domain = (
        return_path_addr.split("@")[-1].lower()
        if return_path_addr and "@" in return_path_addr
        else None
    )

    if reply_domain and from_domain and reply_domain != from_domain:
        findings.append(
            HeaderAnomaly(
                kind="reply_to_mismatch",
                detail=f"From domain '{from_domain}' does not match Reply-To domain '{reply_domain}'",
                severity="high",
            )
        )

    if return_domain and from_domain and return_domain != from_domain:
        findings.append(
            HeaderAnomaly(
                kind="return_path_mismatch",
                detail=f"From domain '{from_domain}' does not match Return-Path domain '{return_domain}'",
                severity="medium",
            )
        )

    if from_display_name and from_domain:
        # crude lookalike check: does the display name contain a different
        # registrable-looking domain/brand than the actual From address?
        display_lower = from_display_name.lower()
        domain_root = from_domain.split(".")[0]
        if "@" in display_lower or (
            re.search(r"[a-z0-9-]+\.(com|net|org|co)\b", display_lower)
            and domain_root not in display_lower
        ):
            findings.append(
                HeaderAnomaly(
                    kind="display_name_spoofing",
                    detail=f"Display name '{from_display_name}' looks like it references a different domain than '{from_domain}'",
                    severity="high",
                )
            )

    for mech, verdict in (("spf", auth.spf), ("dkim", auth.dkim), ("dmarc", auth.dmarc)):
        if verdict is None:
            findings.append(
                HeaderAnomaly(
                    kind=f"{mech}_missing",
                    detail=f"No {mech.upper()} result present in Authentication-Results",
                    severity="low",
                )
            )
        elif verdict not in ("pass", "none"):
            findings.append(
                HeaderAnomaly(
                    kind=f"{mech}_fail",
                    detail=f"{mech.upper()} verdict is '{verdict}'",
                    severity="high",
                )
            )

    return findings


def analyze_headers(path: str | Path) -> ParsedEmail:
    """Top-level entry point: load an .eml file and return structured findings."""
    msg = load_eml(path)

    from_display_name, from_addr = parseaddr(msg.get("From", ""))
    _, reply_to_addr = parseaddr(msg.get("Reply-To", ""))
    _, return_path_addr = parseaddr(msg.get("Return-Path", ""))
    to_addrs = [addr for _, addr in getaddresses(msg.get_all("To", []))]

    auth = parse_auth_results(msg)
    anomalies = detect_anomalies(
        from_display_name or None,
        from_addr or None,
        reply_to_addr or None,
        return_path_addr or None,
        auth,
    )

    return ParsedEmail(
        subject=msg.get("Subject"),
        from_addr=from_addr or None,
        from_display_name=from_display_name or None,
        reply_to_addr=reply_to_addr or None,
        return_path_addr=return_path_addr or None,
        to_addrs=to_addrs,
        date=msg.get("Date"),
        message_id=msg.get("Message-ID"),
        received_chain=_extract_received_chain(msg),
        auth_results=auth,
        anomalies=anomalies,
    )
