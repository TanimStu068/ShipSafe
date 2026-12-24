"""Scanner modules. Each one turns source files into masked findings."""

from .secrets import scan_secrets

__all__ = ["scan_secrets"]
