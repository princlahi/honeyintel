"""Low-interaction honeypot sensors.

Safety invariants (enforced by tests in ``tests/test_safety.py``):

* nothing in this package spawns processes, evaluates code or opens outbound
  network connections - sensors only *accept* connections;
* the fake shell pattern-matches input and returns scripted output;
* URLs typed by attackers are recorded as indicators, never fetched;
* every read is bounded by size caps and timeouts.
"""
