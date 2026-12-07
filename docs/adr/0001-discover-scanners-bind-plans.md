# Discover scanners automatically while binding plans to their identity

Sherlock should find installed scanners and Git on `PATH` and allow explicit executable selection, rather than requiring people to repeat binary paths. An executable plan still records the resolved scanner and Git identities and scanner profile; changed or unresolvable executables require a new plan or explicit selection. This balances a human-friendly workflow with reproducible review and verification. Version-manager shims need reliable resolution, with a direct-path fallback.
