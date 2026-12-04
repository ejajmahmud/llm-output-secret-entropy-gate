"""LLM Output Secret Entropy Gate: streaming and batch secret scanning with allowlisting."""
from .core import (
    GateConfig,
    ScanResult,
    SecretEntropyGate,
    SecretFinding,
    StreamingSecretGate,
    shannon_entropy,
)
__version__ = "0.1.0"
