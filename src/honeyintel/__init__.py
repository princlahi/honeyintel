"""honeyintel - Honeypot Threat Intelligence Platform.

Three cooperating parts:

* :mod:`honeyintel.sensors` - low-interaction SSH / HTTP / Telnet honeypot
  sensors that log attacker behaviour as JSON Lines and never execute anything.
* :mod:`honeyintel.engine` - ingestion, enrichment, rule-based and ML detection
  mapped to MITRE ATT&CK, and indicator extraction (CSV / STIX 2.1).
* :mod:`honeyintel.reporting` / :mod:`honeyintel.dashboard` - threat reports and
  an analyst dashboard.
"""

__version__ = "1.0.0"

__all__ = ["__version__"]
