"""Scanner modules. Each one turns source files into masked findings."""

from .packages import PackageScanOutcome, scan_packages
from .risky_code import (
    RiskyCodeOutcome,
    RiskyCodeUnavailable,
    scan_risky_code,
)
from .secrets import scan_secrets
from .vulnerabilities import VulnerabilityScanOutcome, scan_vulnerabilities

__all__ = [
    "PackageScanOutcome",
    "RiskyCodeOutcome",
    "RiskyCodeUnavailable",
    "VulnerabilityScanOutcome",
    "scan_packages",
    "scan_risky_code",
    "scan_secrets",
    "scan_vulnerabilities",
]
