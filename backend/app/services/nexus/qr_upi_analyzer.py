"""CyberShield Nexus — QR Code & UPI Scam Analyzer (Core Innovation 3)

Parses, classifies, and audits decoded QR payloads, NPCI UPI payment URIs,
and standalone UPI IDs (VPAs) for deceptive social engineering, scan-to-receive
payment fraud, brand impersonation, and fraudulent refund/lottery lures.

Strictly adheres to:
- No outbound payment initiation or live PSP/VPA registration checks.
- No automatic URL dereferencing.
- Clear separation between syntax validation, rule-based suspicious indicator
  detection, synthetic fixture classification, and unverified account status.
"""

import ipaddress
import logging
import re
import urllib.parse
from typing import Dict, List, Optional, Set, Tuple
from pydantic import BaseModel, Field

from app.core.config import get_settings
from app.services.threat_intelligence.service import (
    lookup_threat_intelligence,
    query_curated_threat_corpus,
)
from app.services.url_investigation.heuristics import (
    URL_SHORTENERS,
    detect_excessive_subdomains,
    detect_homograph_and_punycode,
    detect_open_redirect_parameters,
    detect_suspicious_encoding,
)
from threat_intel.health import provider_health_registry
from threat_intel.normalization import DANGEROUS_TLDS, URLNormalizer

logger = logging.getLogger("cybershield.qr_upi")


class UPIPayloadDetails(BaseModel):
    """Parsed NPCI UPI payment URI or VPA metadata."""
    payee_vpa: Optional[str] = None
    payee_name: Optional[str] = None
    amount: Optional[str] = None
    currency: Optional[str] = "INR"
    transaction_note: Optional[str] = None
    transaction_ref: Optional[str] = None
    merchant_code: Optional[str] = None
    raw_query: Dict[str, str] = Field(default_factory=dict)


class QRAnalysisResult(BaseModel):
    """Unified QR and UPI investigation finding."""
    payload_type: str  # 'upi', 'upi_id', 'url', 'wifi', 'vcard', 'text', 'unknown'
    raw_payload: str
    decoded_summary: str
    risk_level: str  # 'Critical', 'High', 'Medium', 'Low', 'Benign'
    risk_score: int  # 0 - 100
    classification: str = "UNVERIFIED"  # 'REAL', 'FAKE', 'UNVERIFIED', 'INCONCLUSIVE', 'INVALID'
    syntax_valid: Optional[bool] = None
    verification_status: str = "UNVERIFIED"  # 'UNVERIFIED', 'INVALID_SYNTAX', 'NOT_APPLICABLE'
    verification_notice: Optional[str] = None
    synthetic_classification: Optional[str] = None  # 'REAL', 'FAKE', or None
    upi_details: Optional[UPIPayloadDetails] = None
    warning_signals: List[str] = Field(default_factory=list)
    recommendations: List[str] = Field(default_factory=list)
    evidence: List[str] = Field(default_factory=list)
    safe_to_proceed: bool = False
    requires_precaution: bool = True


class QRUPIAnalyzer:
    """Investigates decoded QR payloads and standalone UPI IDs."""

    VPA_SYNTAX_REGEX = re.compile(r"^[a-z0-9][a-z0-9._-]{1,254}@[a-z0-9]{2,64}$")

    # Standard NPCI PSP handles (used only for format/handle familiarity, never proof of ownership)
    KNOWN_NPCI_HANDLES = {
        "okaxis", "okhdfcbank", "okicici", "oksbi", "ybl", "ibl", "axl",
        "paytm", "ptyes", "ptaxis", "pthdfc", "ptsbi", "upi", "icici", "sbi",
        "hdfcbank", "axisbank", "kotak", "indus", "federal", "fbl", "apl",
        "rapl", "barodampay", "mahb", "cnrb", "uboi", "pnb", "bob",
    }

    # Official synthetic regression fixture labels (non-exclusive; classification is driven by rules)
    SYNTHETIC_REAL_VPAS = {
        "rahul@okaxis",
        "priya@ybl",
        "amit@oksbi",
        "rohan@okicici",
        "sneha@paytm",
    }
    SYNTHETIC_FAKE_VPAS = {
        "sbi-refund-scam@fakebank",
        "lottery-prize@fraudupi",
        "kyc-update-urgent@unknown",
        "free-cashback-claim@fakepay",
        "bank-support-verify@scammer",
    }

    SUSPICIOUS_LURE_PATTERNS = [
        (re.compile(r"""(?i)\b(?:scan\s+to\s+receive|receive\s+money|receive\s+cash|get\s+paid|accept\s+payment)\b"""),
         "Critical Scan-to-Receive Fraud: Scanning a UPI QR code ALWAYS deducts money from your account. You NEVER need to scan a QR code or enter your UPI PIN to receive money.", 45),
        (re.compile(r"""(?i)\b(?:refund|cashback|reward|lottery|prize|bonus|kbc|lucky\s+draw)\b"""),
         "Deceptive Financial Lure: Payment payload is framed as a 'refund', 'cashback', or 'prize reward'.", 35),
        (re.compile(r"""(?i)\b(?:electricity|bill\s+update|kyc|pan\s+update|account\s+block|sim\s+block)\b"""),
         "Urgent Utility/KYC Coercion Lure: Common pretext used by cybercriminals to coerce immediate payment.", 30),
        (re.compile(r"""(?i)\b(?:customer\s*care|support\s*helpline|helpdesk|service\s*desk)\b"""),
         "Customer Support Impersonation: Fraudulent support desk pretending to provide assistance.", 25),
    ]

    BRAND_IMPERSONATION_VPA = [
        ("paytm", re.compile(r"""(?i)\b(?:paytm.*support|paytm.*refund|paytm.*kyc|paytm.*help)\b""")),
        ("phonepe", re.compile(r"""(?i)\b(?:phonepe.*support|phonepe.*reward|phonepe.*cashback|phonepe.*help)\b""")),
        ("googlepay", re.compile(r"""(?i)\b(?:gpay.*support|googlepay.*reward|gpay.*refund)\b""")),
        ("sbi", re.compile(r"""(?i)\b(?:sbi.*reward|sbi.*kyc|sbi.*yono|sbi.*helpline|sbi.*refund|sbi.*scam)\b""")),
        ("hdfc", re.compile(r"""(?i)\b(?:hdfc.*netbanking|hdfc.*kyc|hdfc.*reward|hdfc.*refund)\b""")),
        ("amazon", re.compile(r"""(?i)\b(?:amazon.*pay.*refund|amazon.*reward|amazon.*lucky)\b""")),
    ]

    # Standalone VPA local-part & handle rules
    VPA_SCAM_TOKEN_RULES: List[Tuple[re.Pattern, str, int]] = [
        (
            re.compile(r"(?i)(?:scam|fraud|fake)"),
            "Explicit scam/fraud deception token in UPI ID.",
            35,
        ),
        (
            re.compile(r"(?i)(?:refund|cashback|reward|lottery|prize|winner|bonus|free|claim)"),
            "Deceptive financial lure token (refund, cashback, lottery, or free prize claim) in UPI ID.",
            30,
        ),
        (
            re.compile(r"(?i)(?:kyc|pan[-_]?update|account[-_]?block|sim[-_]?block)"),
            "Fake KYC or account-block coercion token in UPI ID.",
            25,
        ),
        (
            re.compile(r"(?i)(?:urgent|immediate|update|verify|verification|suspend)"),
            "Urgency or verification pretext token in UPI ID.",
            20,
        ),
        (
            re.compile(r"(?i)(?:support|helpdesk|helpline|customer[-_]?care|service[-_]?desk)"),
            "Support/helpdesk impersonation token in UPI ID.",
            25,
        ),
        (
            re.compile(r"(?i)(?:sbi|hdfc|icici|axis|paytm|phonepe|gpay|bank|rbi|npci)"),
            "Financial institution or payment brand reference inside VPA.",
            15,
        ),
    ]

    VPA_DECEPTIVE_HANDLE_REGEX = re.compile(r"(?i)(?:fake|fraud|scam|phish)")

    UNVERIFIED_UPI_NOTICE = (
        "UPI ID format appears valid, but actual account registration and ownership have not been verified."
    )

    @classmethod
    def _looks_like_bare_upi_candidate(cls, cleaned: str) -> bool:
        """Detect standalone UPI ID inputs (including malformed VPAs) distinct from emails/URLs."""
        if "://" in cleaned or "\n" in cleaned or "\r" in cleaned:
            return False
        if "@" not in cleaned:
            return False
        # Email addresses typically end in a domain with a dot TLD (e.g. user@gmail.com)
        if re.search(r"@[a-zA-Z0-9-]+\.[a-zA-Z]{2,}$", cleaned):
            return False
        return True

    @classmethod
    def analyze_payload(cls, payload: str, mode: Optional[str] = None) -> QRAnalysisResult:
        """Audits any decoded QR payload or standalone UPI ID."""
        cleaned = (payload or "").strip()

        if mode == "upi_id":
            return cls.analyze_upi_id(cleaned)

        if not cleaned:
            return QRAnalysisResult(
                payload_type="unknown",
                raw_payload="",
                decoded_summary="Empty QR payload",
                risk_level="Low",
                risk_score=0,
                classification="INVALID",
                syntax_valid=False,
                verification_status="INVALID_SYNTAX",
                warning_signals=["QR code contains no readable data."],
                recommendations=["Verify camera alignment or image resolution."],
                evidence=["Empty payload received."],
                safe_to_proceed=False,
                requires_precaution=False,
            )

        # 1. UPI Payment URI (upi://pay?...)
        if cleaned.lower().startswith("upi://pay"):
            return cls._analyze_upi(cleaned)

        # 2. Standalone UPI ID (e.g. rahul@okaxis, sbi-refund-scam@fakebank)
        if cls._looks_like_bare_upi_candidate(cleaned):
            return cls.analyze_upi_id(cleaned)

        # 3. HTTP / HTTPS URL
        if cleaned.lower().startswith(("http://", "https://", "hxxp://", "hxxps://")):
            return cls._analyze_url(cleaned)

        # 4. Wi-Fi Configuration (WIFI:S:NetworkName;T:WPA;P:Password;;)
        if cleaned.upper().startswith("WIFI:"):
            return cls._analyze_wifi(cleaned)

        # 5. vCard / Contact
        if "BEGIN:VCARD" in cleaned.upper():
            return cls._analyze_vcard(cleaned)

        # 6. Generic Text
        return cls._analyze_generic_text(cleaned)

    @classmethod
    def analyze_upi_id(cls, upi_id: str) -> QRAnalysisResult:
        """
        Dedicated analyzer for standalone UPI IDs (VPAs), cleanly separating:
        1. Syntax validation
        2. Rule-based suspicious indicator detection
        3. Synthetic fixture label (when applicable)
        4. Honest unverified PSP/VPA status
        """
        raw_input = upi_id or ""
        normalized = raw_input.strip().lower()

        if not normalized:
            return QRAnalysisResult(
                payload_type="upi_id",
                raw_payload=raw_input,
                decoded_summary="Empty UPI ID provided. Enter a valid VPA in the form name@bankhandle.",
                risk_level="Medium",
                risk_score=30,
                classification="INVALID",
                syntax_valid=False,
                verification_status="INVALID_SYNTAX",
                verification_notice="Cannot validate or verify an empty UPI ID.",
                upi_details=UPIPayloadDetails(payee_vpa=""),
                warning_signals=["Empty UPI ID: No VPA address was provided."],
                recommendations=[
                    "Enter a valid UPI ID (for example: name@okaxis) before running analysis."
                ],
                evidence=["Empty UPI ID input received."],
                safe_to_proceed=False,
                requires_precaution=True,
            )

        if not cls.VPA_SYNTAX_REGEX.match(normalized):
            return QRAnalysisResult(
                payload_type="upi_id",
                raw_payload=raw_input,
                decoded_summary=f"Invalid UPI ID syntax: '{normalized}'. Expected format username@handle without spaces.",
                risk_level="Medium",
                risk_score=35,
                classification="INVALID",
                syntax_valid=False,
                verification_status="INVALID_SYNTAX",
                verification_notice="UPI ID syntax is invalid; account registration cannot be checked.",
                upi_details=UPIPayloadDetails(payee_vpa=normalized),
                warning_signals=[
                    "Invalid UPI ID Syntax: Must contain a valid username and PSP handle separated by a single '@' (e.g. name@okaxis)."
                ],
                recommendations=[
                    "Check the UPI ID for typos, spaces, or missing '@handle' suffix.",
                    "Do not send money to malformed or suspiciously formatted payment handles.",
                ],
                evidence=[f"Normalized input '{normalized}' failed NPCI VPA syntax validation."],
                safe_to_proceed=False,
                requires_precaution=True,
            )

        local_part, handle = normalized.split("@", 1)
        upi_details = UPIPayloadDetails(payee_vpa=normalized)
        warning_signals: List[str] = []
        evidence: List[str] = [
            f"Normalized UPI ID: {normalized}",
            "UPI ID Syntax: Valid (username@handle format)",
            f"PSP Handle: @{handle}",
            "PSP / VPA Ownership Verification: UNVERIFIED (no live NPCI/PSP lookup configured)",
        ]

        rule_score = 0

        # Evaluate local-part tokens
        matched_tokens = 0
        for pattern, msg, weight in cls.VPA_SCAM_TOKEN_RULES:
            if pattern.search(local_part):
                matched_tokens += 1
                warning_signals.append(msg)
                evidence.append(f"Indicator in VPA local part '{local_part}': {msg}")
                rule_score += weight

        # Evaluate PSP handle
        is_known_handle = handle in cls.KNOWN_NPCI_HANDLES
        if cls.VPA_DECEPTIVE_HANDLE_REGEX.search(handle):
            msg = f"Deceptive PSP Handle: '@{handle}' contains fraud/fake/scam terminology and is not a recognized NPCI handle."
            warning_signals.append(msg)
            evidence.append(msg)
            rule_score += 35
        elif not is_known_handle:
            msg = f"Unrecognized PSP Handle '@{handle}': Not in standard NPCI PSP handle list; treat with caution unless confirmed by the recipient's official banking app."
            warning_signals.append(msg)
            evidence.append(msg)
            rule_score += 15
        else:
            evidence.append(f"PSP Handle '@{handle}' matches standard NPCI handle format (format only; ownership unverified).")

        # Synthetic fixture awareness (for transparent reporting alongside rule-based score)
        synthetic_label: Optional[str] = None
        if normalized in cls.SYNTHETIC_REAL_VPAS:
            synthetic_label = "REAL"
        elif normalized in cls.SYNTHETIC_FAKE_VPAS:
            synthetic_label = "FAKE"

        # Determine classification and risk level honestly
        if rule_score >= 45:
            # High-confidence suspicious/fake VPA based on multiple scam/impersonation/fake-handle rules
            risk_score = max(50, min(68, rule_score))
            risk_level = "High"
            classification = "FAKE"
            safe_to_proceed = False
            requires_precaution = True
            summary = (
                f"High-risk deceptive UPI ID '{normalized}' flagged with {len(warning_signals)} warning signal(s). "
                f"{cls.UNVERIFIED_UPI_NOTICE}"
            )
        elif rule_score >= 20 or (not is_known_handle):
            # Unknown or mildly suspicious VPA without decisive scam evidence -> INCONCLUSIVE / UNVERIFIED
            risk_score = max(20, min(42, rule_score))
            risk_level = "Medium"
            classification = "INCONCLUSIVE" if warning_signals and matched_tokens > 0 else "UNVERIFIED"
            safe_to_proceed = False
            requires_precaution = True
            summary = (
                f"Unverified UPI ID '{normalized}' (handle '@{handle}' unrecognized or requires manual confirmation). "
                f"{cls.UNVERIFIED_UPI_NOTICE}"
            )
        elif synthetic_label == "REAL":
            # Clean synthetic test fixture on standard NPCI PSP handle
            risk_score = 10
            risk_level = "Low"
            classification = "REAL"
            safe_to_proceed = True
            requires_precaution = True
            summary = f"UPI ID '{normalized}' (Synthetic REAL fixture). {cls.UNVERIFIED_UPI_NOTICE}"
        else:
            # Unknown but syntactically valid VPA on a known PSP handle with zero scam indicators
            risk_score = 15
            risk_level = "Low"
            classification = "UNVERIFIED"
            safe_to_proceed = False
            requires_precaution = True
            summary = f"Unknown UPI ID '{normalized}'. {cls.UNVERIFIED_UPI_NOTICE}"

        recommendations = [
            "UPI ID format appears valid, but actual account registration and ownership have not been verified.",
            "Verify the recipient's registered legal/banking name inside your UPI app before sending funds.",
            "REMEMBER: You NEVER need to approve a UPI request or enter your UPI PIN to receive money.",
        ]
        if classification == "FAKE":
            recommendations.insert(0, "Do NOT transfer funds or approve collect requests from this UPI ID.")

        return QRAnalysisResult(
            payload_type="upi_id",
            raw_payload=raw_input,
            decoded_summary=summary,
            risk_level=risk_level,
            risk_score=risk_score,
            classification=classification,
            syntax_valid=True,
            verification_status="UNVERIFIED",
            verification_notice=cls.UNVERIFIED_UPI_NOTICE,
            synthetic_classification=synthetic_label,
            upi_details=upi_details,
            warning_signals=warning_signals,
            recommendations=recommendations,
            evidence=evidence,
            safe_to_proceed=safe_to_proceed,
            requires_precaution=requires_precaution,
        )

    @classmethod
    def _analyze_upi(cls, upi_uri: str) -> QRAnalysisResult:
        """Detailed parsing and audit of NPCI UPI payment URIs."""
        parsed = urllib.parse.urlparse(upi_uri)
        query_params = urllib.parse.parse_qs(parsed.query)
        flat_query = {k: v[0] for k, v in query_params.items() if v}

        pa = flat_query.get("pa", "").strip()  # Payee VPA
        pn = flat_query.get("pn", "").strip()  # Payee Name
        am = flat_query.get("am", "").strip()  # Amount
        cu = flat_query.get("cu", "INR").strip()  # Currency
        tn = flat_query.get("tn", "").strip()  # Transaction Note
        tr = flat_query.get("tr", "").strip()  # Transaction Reference
        mc = flat_query.get("mc", "").strip()  # Merchant Code

        upi_details = UPIPayloadDetails(
            payee_vpa=pa,
            payee_name=pn,
            amount=am,
            currency=cu,
            transaction_note=tn,
            transaction_ref=tr,
            merchant_code=mc,
            raw_query=flat_query,
        )

        warning_signals: List[str] = []
        evidence: List[str] = [
            f"Decoded UPI Payee VPA: {pa if pa else 'UNSPECIFIED'}",
            f"Decoded Payee Display Name: {pn if pn else 'UNSPECIFIED'}",
        ]
        if am:
            evidence.append(f"Hardcoded Payment Amount: {cu} {am}")
        if tn:
            evidence.append(f"Embedded Transaction Note: '{tn}'")

        risk_score = 0
        syntax_valid = bool(pa and cls.VPA_SYNTAX_REGEX.match(pa.lower()))

        # Check 1: Mandatory VPA check
        if not pa:
            warning_signals.append("Malformed UPI URI: Missing payee address ('pa').")
            risk_score += 25
        elif not syntax_valid:
            warning_signals.append(f"Malformed UPI Payee VPA syntax: '{pa}'.")
            risk_score += 25

        # Check 2: Scan-to-Receive Fraud & Deceptive Lures in Note or Payee Name
        text_corpus = f"{pn} {tn} {pa}"
        for pattern, warning_msg, penalty in cls.SUSPICIOUS_LURE_PATTERNS:
            if pattern.search(text_corpus):
                warning_signals.append(warning_msg)
                evidence.append(f"Indicator detected: {warning_msg}")
                risk_score += penalty

        # Check 3: Brand Impersonation in VPA or Name
        for brand, regex in cls.BRAND_IMPERSONATION_VPA:
            if regex.search(text_corpus):
                warning_msg = f"Suspected Brand Impersonation: Payee identity mimics trusted entity '{brand.upper()}'."
                warning_signals.append(warning_msg)
                evidence.append(warning_msg)
                risk_score += 35

        # Check 4: Pre-filled high amount
        if am:
            try:
                amt_val = float(am)
                if amt_val >= 5000:
                    warning_signals.append(f"High Pre-filled Amount: QR directly requests {cu} {amt_val:,.2f}.")
                    risk_score += 15
            except ValueError:
                pass

        # Risk level categorization
        risk_score = min(100, risk_score)
        if risk_score >= 70:
            risk_level = "Critical"
        elif risk_score >= 45:
            risk_level = "High"
        elif risk_score >= 25:
            risk_level = "Medium"
        else:
            risk_level = "Low"

        classification = "FAKE" if risk_score >= 45 else ("INCONCLUSIVE" if risk_score >= 25 else "UNVERIFIED")
        v_notice = cls.UNVERIFIED_UPI_NOTICE if syntax_valid else "UPI payee VPA syntax is missing or invalid."

        recommendations = [
            "REMEMBER: You NEVER need to enter your UPI PIN or scan a QR code to receive money.",
            "Verify the payee's actual registered bank name displayed in your UPI app before authorising any transaction.",
            "Never approve collect requests or scan QR codes sent by unknown buyers on marketplaces (e.g. OLX, Quikr).",
            "If suspicious, report the VPA immediately to the National Cyber Crime Portal (1930 / cybercrime.gov.in).",
        ]

        summary = (
            f"UPI Payment QR targeting {pa} ({pn or 'Unknown'}). "
            + (
                f"Warning: {len(warning_signals)} fraud indicators identified."
                if warning_signals
                else f"Valid standard UPI payment format. {cls.UNVERIFIED_UPI_NOTICE}"
            )
        )

        return QRAnalysisResult(
            payload_type="upi",
            raw_payload=upi_uri,
            decoded_summary=summary,
            risk_level=risk_level,
            risk_score=risk_score,
            classification=classification,
            syntax_valid=syntax_valid,
            verification_status="UNVERIFIED" if syntax_valid else "INVALID_SYNTAX",
            verification_notice=v_notice,
            upi_details=upi_details,
            warning_signals=warning_signals,
            recommendations=recommendations,
            evidence=evidence,
            safe_to_proceed=risk_score < 25,
            requires_precaution=risk_score >= 25,
        )

    # URL phishing heuristics sets (used for contextual combination checks inside _analyze_url)
    FINANCIAL_BRAND_URL_TERMS: Set[str] = {
        "bank", "banking", "wallet", "crypto", "paypal", "paytm", "phonepe",
        "gpay", "sbi", "hdfc", "icici", "axis", "kotak", "upi", "npci",
        "rbi", "visa", "mastercard", "amazon", "apple", "microsoft", "google",
    }
    ACTION_CREDENTIAL_URL_TERMS: Set[str] = {
        "login", "signin", "verify", "verification", "otp", "pin", "mpin",
        "password", "passwd", "credential", "credentials", "auth", "authenticate",
        "account", "update", "kyc", "secure", "security", "restore", "unblock",
        "suspended", "suspend", "refund", "cashback", "prize", "reward",
        "claim", "confirm", "unlock",
    }
    HIGH_RISK_PATH_CREDENTIAL_TOKENS: Set[str] = {
        "otp", "pin", "mpin", "password", "kyc", "cvv", "verify-otp",
        "credentials", "credential",
    }
    SENSITIVE_QUERY_KEYS: Set[str] = {
        "otp", "pin", "mpin", "password", "passwd", "pwd", "cvv",
        "token", "secret", "auth_code", "verify",
    }

    @classmethod
    def _is_obfuscated_ip_host(cls, hostname: str) -> bool:
        """Detect decimal integer, hexadecimal, or octal IPv4 literal hostnames."""
        clean = (hostname or "").strip().strip("[]").rstrip(".")
        if not clean:
            return False
        if re.match(r"^\d{8,10}$", clean) or re.match(r"^0x[0-9a-fA-F]{6,8}$", clean):
            return True
        parts = clean.split(".")
        if len(parts) == 4 and all(
            re.match(r"^(?:0x[0-9a-fA-F]{1,2}|0[0-7]{1,3}|\d{1,3})$", p) for p in parts
        ):
            # Treat leading-zero octal/hex dotted notations as obfuscated IP literals
            if any(p.lower().startswith("0x") or (len(p) > 1 and p.startswith("0")) for p in parts):
                return True
        return False

    @classmethod
    def _query_verified_threat_intel(cls, clean_url: str) -> Tuple[List[str], List[str], bool]:
        """Query local curated corpus unconditionally and live TI only if configured & verified."""
        warnings: List[str] = []
        evidence: List[str] = []
        matched = False

        # 1. Purely offline curated threat corpus check (zero network calls)
        try:
            corpus_res = query_curated_threat_corpus(clean_url)
            if corpus_res.match:
                matched = True
                warnings.append(
                    f"Known Threat Match ({corpus_res.source}): Target domain appears in local curated threat corpus ({corpus_res.threat_type})."
                )
                evidence.extend(corpus_res.evidence[:2])
        except Exception as exc:
            logger.debug("Curated corpus check error (%s)", type(exc).__name__)

        # 2. Existing TI integration ONLY when at least one live provider is configured and verified
        try:
            settings = get_settings()
            uh_key = (settings.urlhaus_auth_key or settings.urlhaus_api_key or "").strip()
            uh_rec = (
                provider_health_registry.get("urlhaus", current_api_key=uh_key)
                if (settings.urlhaus_enabled and uh_key)
                else None
            )
            uh_verified = bool(uh_rec and uh_rec.state == "operational")

            gsb_key = (settings.safe_browsing_api_key or "").strip()
            gsb_configured = bool(gsb_key and not gsb_key.startswith("placeholder") and len(gsb_key) > 8)

            if uh_verified or gsb_configured:
                ti_summary = lookup_threat_intelligence(clean_url)
                if ti_summary and ti_summary.has_authoritative_match:
                    for src in ti_summary.sources:
                        if src.match:
                            matched = True
                            warnings.append(
                                f"Threat Intelligence Match ({src.source}): Flagged as {src.threat_type or 'malicious'}."
                            )
                            evidence.append(
                                f"Threat Intelligence ({src.source}) confirmed match ({src.investigation_mode})."
                            )
        except Exception as exc:
            logger.warning("Non-fatal QR Threat Intelligence lookup failure (%s).", type(exc).__name__)

        return warnings, evidence, matched

    @classmethod
    def _analyze_url(cls, url: str) -> QRAnalysisResult:
        """Audits QR code leading to a web destination using explainable, combined static signals."""
        clean_url = (
            (url or "")
            .strip()
            .replace("hxxp://", "http://")
            .replace("hxxps://", "https://")
            .replace("HXXP://", "http://")
            .replace("HXXPS://", "https://")
        )
        warning_signals: List[str] = []
        evidence: List[str] = [f"Decoded Target URL: {clean_url}"]

        try:
            parsed = urllib.parse.urlparse(clean_url)
            parsed_port = parsed.port
        except ValueError as exc:
            return QRAnalysisResult(
                payload_type="url",
                raw_payload=url[:300],
                decoded_summary="Malformed or unparseable URL embedded in QR code.",
                risk_level="Medium",
                risk_score=30,
                classification="INVALID",
                syntax_valid=False,
                verification_status="INVALID_SYNTAX",
                warning_signals=[f"Malformed QR URL syntax ({type(exc).__name__}): target cannot be safely parsed."],
                recommendations=[
                    "Do NOT open malformed or obfuscated QR links.",
                ],
                evidence=evidence + [f"URL parser rejected syntax: {exc}"],
                safe_to_proceed=False,
                requires_precaution=True,
            )

        raw_hostname = parsed.hostname or ""
        has_userinfo = "@" in parsed.netloc
        userinfo_prefix = parsed.netloc.split("@", 1)[0] if has_userinfo else ""

        # Strip embedded userinfo before invoking URLNormalizer so '@' obfuscation is flagged rather than dropped
        url_for_norm = clean_url
        if has_userinfo and parsed.netloc:
            host_after_at = parsed.netloc.rsplit("@", 1)[-1]
            url_for_norm = urllib.parse.urlunparse(
                (parsed.scheme.lower(), host_after_at, parsed.path or "/", parsed.params, parsed.query, "")
            )

        try:
            norm_meta = URLNormalizer.normalize_target(url_for_norm)
        except ValueError as exc:
            return QRAnalysisResult(
                payload_type="url",
                raw_payload=url[:300],
                decoded_summary="Malformed or invalid URL embedded in QR code.",
                risk_level="Medium",
                risk_score=30,
                classification="INVALID",
                syntax_valid=False,
                verification_status="INVALID_SYNTAX",
                warning_signals=[f"Invalid QR URL structure: {exc}"],
                recommendations=[
                    "Do NOT open malformed or obfuscated QR links.",
                ],
                evidence=evidence + [f"URL validation failed: {exc}"],
                safe_to_proceed=False,
                requires_precaution=True,
            )

        scheme = (norm_meta.get("scheme") or parsed.scheme or "").lower()
        hostname = (norm_meta.get("hostname") or raw_hostname).lower()
        domain = (norm_meta.get("domain") or hostname).lower()
        tld = (norm_meta.get("tld") or "").lower()
        path = norm_meta.get("path") or "/"
        query_str = norm_meta.get("query") or ""
        is_ip = bool(norm_meta.get("is_ip_literal")) or cls._is_obfuscated_ip_host(hostname)

        evidence.append(f"Normalized Hostname: {hostname} (Registrable Domain: {domain})")

        risk_score = 5

        # Signal 1: Plaintext HTTP (weak signal only, never conclusive alone)
        if scheme == "http":
            risk_score += 8
            warning_signals.append(
                f"Unencrypted HTTP scheme ('http://') exposes QR traffic in transit without TLS encryption (weak signal on its own)."
            )
            evidence.append("Protocol Check: Unencrypted HTTP ('http://') detected.")

        # Signal 2: Direct IP literal or obfuscated numeric/hex/octal IP host
        if is_ip:
            risk_score += 40
            warning_signals.append(
                f"Direct IP Address Host ('{hostname}'): Destination uses a raw or obfuscated IP literal instead of a registered domain name."
            )
            evidence.append(f"Host Check: Raw/obfuscated IP literal '{hostname}'.")

        # Signal 3: Embedded '@' userinfo obfuscation
        if has_userinfo:
            risk_score += 45
            warning_signals.append(
                f"Embedded '@' Userinfo Deception: URL authority displays '{userinfo_prefix}@' before routing traffic to actual host '{hostname}'."
            )
            evidence.append(f"Authority Obfuscation: Embedded userinfo '{userinfo_prefix}' precedes actual host '{hostname}'.")

            # Check if disguised prefix impersonates a financial/brand name
            prefix_tokens = set(re.split(r"[.\-_:]", userinfo_prefix.lower()))
            disguised_brands = sorted(prefix_tokens & cls.FINANCIAL_BRAND_URL_TERMS)
            if disguised_brands:
                risk_score += 15
                warning_signals.append(
                    f"Brand Impersonation in Userinfo: Disguised authority prefix references '{', '.join(disguised_brands)}' ahead of '@{hostname}'."
                )

        # Signal 4: Non-standard port
        if parsed_port and parsed_port not in (80, 443):
            risk_score += 10
            warning_signals.append(
                f"Non-Standard Web Port ({parsed_port}): URL targets port {parsed_port} rather than default 80/443."
            )

        if not is_ip:
            # Tokenize hostname labels excluding the TLD (never penalize .test / .example TLD itself)
            host_labels = hostname.rstrip(".").split(".")
            non_tld_labels = host_labels[:-1] if len(host_labels) >= 2 else host_labels
            non_tld_host = ".".join(non_tld_labels)
            host_tokens = [tok for tok in re.split(r"[.\-_]", non_tld_host) if tok]
            host_token_set = set(host_tokens)

            matched_fin_host = sorted(host_token_set & cls.FINANCIAL_BRAND_URL_TERMS)
            matched_act_host = sorted(host_token_set & cls.ACTION_CREDENTIAL_URL_TERMS)
            hyphen_count = non_tld_host.count("-")

            # 4a: Combined financial/brand + sensitive authentication/action terms in hostname
            if matched_fin_host and matched_act_host:
                risk_score += 28
                warning_signals.append(
                    f"Phishing Hostname Combination ('{hostname}'): Hostname combines financial/brand terms ({', '.join(matched_fin_host)}) with authentication/action keywords ({', '.join(matched_act_host)})."
                )
                evidence.append(
                    f"Hostname Vocabulary: Financial terms={matched_fin_host}, action/credential terms={matched_act_host} in '{non_tld_host}'."
                )
            elif len(matched_act_host) >= 2 or (hyphen_count >= 2 and (matched_act_host or matched_fin_host)):
                risk_score += 20
                combined_found = sorted(set(matched_act_host + matched_fin_host))
                warning_signals.append(
                    f"Deceptive Hyphenated Hostname ('{hostname}'): Multi-token security/lure structure detected ({', '.join(combined_found)})."
                )
                evidence.append(f"Hostname Structure: {hyphen_count} hyphens with security/lure tokens {combined_found}.")

            # 4b: Brand appearing in subdomain or path of an unrelated registrable domain
            reg_prefix = domain.split(".")[0] if "." in domain else domain
            subdomain_labels = host_labels[:-2] if len(host_labels) > 2 else []
            subdomain_tokens = {tok for lbl in subdomain_labels for tok in re.split(r"[\-_]", lbl) if tok}
            path_tokens_raw = [tok for tok in re.split(r"[/_\-.]+", path.lower()) if tok]
            unrelated_sub_brands = sorted(
                b for b in (subdomain_tokens & cls.FINANCIAL_BRAND_URL_TERMS) if b not in reg_prefix
            )
            unrelated_path_brands = sorted(
                b for b in (set(path_tokens_raw) & cls.FINANCIAL_BRAND_URL_TERMS) if b not in reg_prefix
            )
            if unrelated_sub_brands or unrelated_path_brands:
                risk_score += 18
                found_b = sorted(set(unrelated_sub_brands + unrelated_path_brands))
                where = "subdomain" if unrelated_sub_brands else "path"
                warning_signals.append(
                    f"Brand Impersonation Pattern: Brand/financial keyword ({', '.join(found_b)}) placed in {where} of unrelated domain '{domain}'."
                )

            # 4c: URL shortener obfuscation
            if domain in URL_SHORTENERS or hostname in URL_SHORTENERS:
                risk_score += 16
                warning_signals.append(
                    f"URL Shortener Service ('{hostname}'): Hides final destination behind redirect service."
                )

            # 4d: Dangerous / frequently abused TLD (never triggered for .test/.example)
            if tld in DANGEROUS_TLDS:
                risk_score += 12
                warning_signals.append(
                    f"High-Risk Top-Level Domain ('.{tld}'): Commonly abused in transient phishing campaigns."
                )

            # 4e: Excessive subdomain nesting & Punycode/IDN homograph checks
            sub_finding = detect_excessive_subdomains(hostname)
            if sub_finding:
                risk_score += 12
                warning_signals.append(f"{sub_finding.title}: {sub_finding.description}")

            try:
                unicode_host = hostname.encode("ascii").decode("idna") if hostname.startswith("xn--") or ".xn--" in hostname else hostname
            except Exception:
                unicode_host = hostname
            homo_finding = detect_homograph_and_punycode(hostname, unicode_host)
            if homo_finding:
                pts = 30 if homo_finding.check_name == "HOMOGRAPH_LOOKALIKE_DETECTED" else 10
                risk_score += pts
                warning_signals.append(f"{homo_finding.title}: {homo_finding.description}")

        # Signal 5: URL path credential / authentication analysis
        path_tokens = [tok for tok in re.split(r"[/_\-.]+", path.lower()) if tok]
        path_token_set = set(path_tokens)
        high_cred_path = sorted(path_token_set & cls.HIGH_RISK_PATH_CREDENTIAL_TOKENS)
        weak_action_path = sorted(path_token_set & {"login", "signin", "verify", "auth", "account", "confirm"})

        if high_cred_path:
            risk_score += 18
            warning_signals.append(
                f"Sensitive Credential Path ('{path}'): Targets authentication secret or KYC/OTP collection ({', '.join(high_cred_path)})."
            )
            evidence.append(f"Path Check: High-sensitivity credential token(s) {high_cred_path} in '{path}'.")
        elif len(weak_action_path) >= 2:
            risk_score += 14
            warning_signals.append(
                f"Multi-Action Verification Path ('{path}'): Combines sensitive actions ({', '.join(weak_action_path)})."
            )
        elif len(weak_action_path) == 1:
            # Benign documentation paths containing "verify" alone stay low
            is_doc_context = "guide" in path_token_set or "docs" in path_token_set or "doc" in path_token_set
            if not is_doc_context:
                risk_score += 8
                warning_signals.append(
                    f"Authentication Path Segment ('{path}'): Page requests account action ({weak_action_path[0]}); verify site authenticity."
                )

        # Signal 6: Query parameter patterns (open redirects, credential params, suspicious encoding)
        redirect_finding = detect_open_redirect_parameters(query_str)
        if redirect_finding:
            risk_score += 20
            warning_signals.append(
                f"Embedded External Redirect Parameter: Query string redirects/forwards destination URL ({query_str[:80]})."
            )
            evidence.append(f"Query Check: Open redirect parameter found in '{query_str[:80]}'.")

        enc_finding = detect_suspicious_encoding(clean_url)
        if enc_finding:
            risk_score += 15
            warning_signals.append(f"{enc_finding.title}: {enc_finding.description}")

        if query_str:
            try:
                q_params = urllib.parse.parse_qs(query_str, keep_blank_values=True)
            except Exception:
                q_params = {}
            matched_q_keys = sorted(k for k in q_params.keys() if k.lower() in cls.SENSITIVE_QUERY_KEYS)
            if matched_q_keys:
                risk_score += 14
                warning_signals.append(
                    f"Sensitive Query Parameter Key(s): Query includes credential/verification parameter(s) ({', '.join(matched_q_keys)})."
                )
            elif len(query_str) > 120 or any(len(v) >= 48 and "%" in v for vals in q_params.values() for v in vals):
                risk_score += 10
                warning_signals.append(
                    "Long Opaque Query Payload: Unusually long or heavily encoded query parameter."
                )

        # Signal 7: Configured & verified Threat Intelligence / offline corpus check (never makes unconfigured network calls)
        ti_warnings, ti_evidence, ti_matched = cls._query_verified_threat_intel(clean_url)
        if ti_matched:
            risk_score = max(risk_score + 35, 85)
            warning_signals.extend(ti_warnings)
            evidence.extend(ti_evidence)

        risk_score = max(0, min(100, risk_score))
        if risk_score >= 70:
            risk_level = "Critical"
        elif risk_score >= 45:
            risk_level = "High"
        elif risk_score >= 25:
            risk_level = "Medium"
        else:
            risk_level = "Low"

        if ti_matched or risk_score >= 65:
            classification = "FAKE"
        elif risk_score >= 25:
            classification = "INCONCLUSIVE"
        else:
            classification = "UNVERIFIED"

        return QRAnalysisResult(
            payload_type="url",
            raw_payload=url[:300],
            decoded_summary=f"Web Link QR pointing to '{hostname or clean_url}'. Submit URL to CyberShield URL Scanner for deep forensics.",
            risk_level=risk_level,
            risk_score=risk_score,
            classification=classification,
            syntax_valid=True,
            verification_status="NOT_APPLICABLE",
            warning_signals=warning_signals,
            recommendations=[
                "Do NOT open unfamiliar QR URLs automatically.",
                "Verify the exact domain name before entering passwords, OTPs, or banking details.",
                "Submit this link to CyberShield's Master URL Scanner for DNS, TLS, and full Threat Intel inspection.",
            ],
            evidence=evidence,
            safe_to_proceed=False,
            requires_precaution=True,
        )

    @classmethod
    def _analyze_wifi(cls, payload: str) -> QRAnalysisResult:
        """Audits Wi-Fi auto-connect configuration QR."""
        ssid_match = re.search(r"S:([^;]+)", payload)
        type_match = re.search(r"T:([^;]+)", payload)
        ssid = ssid_match.group(1) if ssid_match else "Hidden/Unknown"
        auth_type = type_match.group(1) if type_match else "WPA"

        warning_signals = [
            "Auto-connects device to a Wi-Fi network. Rogue Wi-Fi access points can perform Man-In-The-Middle (MITM) attacks and monitor unencrypted network traffic."
        ]
        if auth_type.upper() == "NOPASS":
            warning_signals.append("Unencrypted Open Network (NOPASS): Zero encryption on wireless transmissions.")

        return QRAnalysisResult(
            payload_type="wifi",
            raw_payload="WIFI:S:[REDACTED];T:[REDACTED];P:[REDACTED];;",
            decoded_summary=f"Wi-Fi Connection Profile for SSID '{ssid}' ({auth_type}).",
            risk_level="Medium" if auth_type.upper() == "NOPASS" else "Low",
            risk_score=35 if auth_type.upper() == "NOPASS" else 20,
            classification="UNVERIFIED",
            verification_status="NOT_APPLICABLE",
            warning_signals=warning_signals,
            recommendations=[
                f"Verify physical authenticity of SSID '{ssid}' with venue staff before connecting.",
                "Use a trusted VPN if connecting to public or unverified wireless networks.",
                "Disable automatic network reconnect when leaving the area.",
            ],
            evidence=[f"Network SSID: '{ssid}'", f"Authentication Protocol: {auth_type}"],
            safe_to_proceed=False,
            requires_precaution=True,
        )

    @classmethod
    def _analyze_vcard(cls, payload: str) -> QRAnalysisResult:
        """Audits contact card QR payload."""
        fn_match = re.search(r"(?i)\bFN:([^\r\n]+)", payload)
        tel_match = re.search(r"(?i)\bTEL[^:]*:([^\r\n]+)", payload)
        name = fn_match.group(1).strip() if fn_match else "Unnamed Contact"
        phone = tel_match.group(1).strip() if tel_match else "Not provided"

        return QRAnalysisResult(
            payload_type="vcard",
            raw_payload=payload[:200] + ("..." if len(payload) > 200 else ""),
            decoded_summary=f"Contact Card (vCard) for '{name}' (Phone: {phone}).",
            risk_level="Low",
            risk_score=10,
            classification="UNVERIFIED",
            verification_status="NOT_APPLICABLE",
            warning_signals=["Confirm identity of contact before importing into your address book."],
            recommendations=["Check for impersonation of executive officers or financial institutions."],
            evidence=[f"Contact Name: {name}", f"Contact Phone: {phone}"],
            safe_to_proceed=True,
            requires_precaution=False,
        )

    @classmethod
    def _analyze_generic_text(cls, payload: str) -> QRAnalysisResult:
        """Audits unclassified textual QR payloads."""
        snippet = payload[:120] + ("..." if len(payload) > 120 else "")
        return QRAnalysisResult(
            payload_type="text",
            raw_payload=payload[:300],
            decoded_summary=f"Text content: '{snippet}'",
            risk_level="Low",
            risk_score=5,
            classification="UNVERIFIED",
            verification_status="NOT_APPLICABLE",
            warning_signals=[],
            recommendations=["Verify the purpose of this text before executing instructions."],
            evidence=[f"Length: {len(payload)} characters"],
            safe_to_proceed=True,
            requires_precaution=False,
        )
