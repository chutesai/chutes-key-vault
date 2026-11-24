"""User-side verifier for Chutes confidential-compute instances (Intel TDX and AMD SEV-SNP).

A verdict trusts the hardware vendor's signature chain and the signed measurement manifest, not the
Chutes validator (the service that places instances and relays their evidence). ``verify_instance``
runs the end-to-end check; ``chutes_attest.cli`` is the ``chutes-attest`` command.
"""

# Keep equal to the version in pyproject.toml.
__version__ = "0.8.5"

from chutes_attest.manifest import ExpectedMeasurements, MeasurementManifest
from chutes_attest.quote import ParsedQuote, QuoteParseError, parse_quote
from chutes_attest.verifier import (
    Check,
    VerificationResult,
    pinned_ssl_context,
    verify_instance,
)

__all__ = [
    "__version__",
    "Check",
    "ExpectedMeasurements",
    "MeasurementManifest",
    "ParsedQuote",
    "QuoteParseError",
    "VerificationResult",
    "parse_quote",
    "pinned_ssl_context",
    "verify_instance",
]
