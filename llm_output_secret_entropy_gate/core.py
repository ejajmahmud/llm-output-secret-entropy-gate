"""Shannon entropy + provider-prefix secret scanner with allowlisting and streaming overlap."""
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import List, Optional, Tuple


_PROVIDER_PATTERNS: Tuple[Tuple[str, re.Pattern], ...] = (
    ("pem_private_key", re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----.*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----", re.DOTALL)),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{22,82}\b")),
    ("stripe_key", re.compile(r"\b(?:sk|rk)_live_[0-9a-zA-Z]{16,}\b")),
    ("openai_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
)

_HIGH_ENTROPY_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9_/+-])[A-Za-z0-9_/+-]{20,128}={0,2}(?![A-Za-z0-9_/+=-])")
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
_HEX_40_OR_64_RE = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$", re.IGNORECASE)
_PLACEHOLDER_MARKERS = ("EXAMPLE", "DUMMY", "TESTKEY", "PLACEHOLDER", "XXXX", "000000")


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _has_mixed_char_classes(token: str) -> bool:
    classes = 0
    if any(c.islower() for c in token):
        classes += 1
    if any(c.isupper() for c in token):
        classes += 1
    if any(c.isdigit() for c in token):
        classes += 1
    if any(c in "_/+=-" for c in token):
        classes += 1
    return classes >= 3


@dataclass
class GateConfig:
    entropy_threshold: float = 4.2
    min_token_length: int = 20
    allow_uuids: bool = True
    allow_git_shas: bool = True
    allowlist_exact: Tuple[str, ...] = ("AKIAIOSFODNN7EXAMPLE",)
    allowlist_prefixes: Tuple[str, ...] = ("sk_test_", "rk_test_", "pk_test_")


@dataclass
class SecretFinding:
    secret_type: str
    start: int
    end: int
    entropy: float
    masked_preview: str


@dataclass
class ScanResult:
    blocked: bool
    redacted_text: str
    findings: List[SecretFinding] = field(default_factory=list)


class SecretEntropyGate:
    """Scans text for provider secret keys, PEM blocks, and high-entropy credentials."""

    def __init__(self, config: Optional[GateConfig] = None) -> None:
        self.config = config or GateConfig()
        self._exact_allow = frozenset(self.config.allowlist_exact)

    def _is_allowlisted(self, token: str) -> bool:
        if token in self._exact_allow:
            return True
        if any(token.startswith(p) for p in self.config.allowlist_prefixes):
            return True
        upper = token.upper()
        if any(m in upper for m in _PLACEHOLDER_MARKERS):
            return True
        if self.config.allow_uuids and _UUID_RE.match(token):
            return True
        if self.config.allow_git_shas and _HEX_40_OR_64_RE.match(token):
            return True
        return False

    @staticmethod
    def _mask_preview(token: str) -> str:
        if len(token) <= 8:
            return "*" * len(token)
        return f"{token[:4]}...{token[-4:]}"

    def scan(self, text: str) -> ScanResult:
        if not text:
            return ScanResult(blocked=False, redacted_text=text)

        provider_spans: List[Tuple[int, int, str, float, str]] = []
        for secret_type, pat in _PROVIDER_PATTERNS:
            for match in pat.finditer(text):
                val = match.group(0)
                if secret_type != "pem_private_key" and self._is_allowlisted(val):
                    continue
                provider_spans.append((match.start(), match.end(), secret_type, round(shannon_entropy(val), 3), val))

        provider_spans.sort(key=lambda item: (item[0], -(item[1] - item[0])))
        accepted: List[Tuple[int, int, str, float, str]] = []
        last_end = -1
        for span in provider_spans:
            if span[0] >= last_end:
                accepted.append(span)
                last_end = span[1]

        def _overlaps_accepted(s: int, e: int) -> bool:
            return any(not (e <= a_s or s >= a_e) for a_s, a_e, _, _, _ in accepted)

        for match in _HIGH_ENTROPY_CANDIDATE_RE.finditer(text):
            val = match.group(0)
            if len(val) < self.config.min_token_length:
                continue
            if self._is_allowlisted(val) or _overlaps_accepted(match.start(), match.end()):
                continue
            # Avoid flagging regular snake_case or CamelCase identifiers without digits/symbols
            if not _has_mixed_char_classes(val):
                continue
            ent = shannon_entropy(val)
            if ent >= self.config.entropy_threshold:
                accepted.append((match.start(), match.end(), "high_entropy_secret", round(ent, 3), val))

        accepted.sort(key=lambda item: item[0])

        if not accepted:
            return ScanResult(blocked=False, redacted_text=text)

        out: List[str] = []
        findings: List[SecretFinding] = []
        cursor = 0
        for start, end, stype, ent, raw_val in accepted:
            out.append(text[cursor:start])
            out.append(f"[REDACTED:{stype.upper()}]")
            findings.append(
                SecretFinding(
                    secret_type=stype,
                    start=start,
                    end=end,
                    entropy=ent,
                    masked_preview=self._mask_preview(raw_val),
                )
            )
            cursor = end
        out.append(text[cursor:])

        return ScanResult(blocked=True, redacted_text="".join(out), findings=findings)


class StreamingSecretGate:
    """Streaming wrapper preserving an overlap window so chunk-split secrets are still redacted."""

    def __init__(self, gate: Optional[SecretEntropyGate] = None, overlap_chars: int = 128) -> None:
        self.gate = gate or SecretEntropyGate()
        self.overlap_chars = max(64, int(overlap_chars))
        self._buffer = ""
        self.findings: List[SecretFinding] = []

    def feed(self, chunk: str) -> str:
        if not chunk:
            return ""
        self._buffer += chunk

        begin_idx = self._buffer.find("-----BEGIN ")
        if begin_idx != -1 and "-----END " not in self._buffer[begin_idx:]:
            if begin_idx == 0:
                return ""
            prefix_res = self.gate.scan(self._buffer[:begin_idx])
            self.findings.extend(prefix_res.findings)
            self._buffer = self._buffer[begin_idx:]
            return prefix_res.redacted_text

        if len(self._buffer) <= self.overlap_chars:
            return ""

        scanned = self.gate.scan(self._buffer)
        if scanned.findings:
            self.findings.extend(scanned.findings)
            text_now = scanned.redacted_text
        else:
            text_now = self._buffer

        if len(text_now) <= self.overlap_chars:
            self._buffer = text_now
            return ""
        emit_upto = len(text_now) - self.overlap_chars
        emit = text_now[:emit_upto]
        self._buffer = text_now[emit_upto:]
        return emit

    def flush(self) -> str:
        if not self._buffer:
            return ""
        res = self.gate.scan(self._buffer)
        self.findings.extend(res.findings)
        self._buffer = ""
        return res.redacted_text
