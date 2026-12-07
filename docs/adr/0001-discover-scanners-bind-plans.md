# Discover scanners automatically while binding plans to their identity

Sherlock should find installed scanners and Git on `PATH` and allow explicit executable selection, rather than requiring people to repeat binary paths. An executable plan still records the resolved scanner and Git identities and scanner profile; changed or unresolvable executables require a new plan or explicit selection. This balances a human-friendly workflow with reproducible review and verification. Version-manager shims need reliable resolution, with a direct-path fallback.

## Shim resolution decision

Initially no version-manager shim is supported for automatic resolution. Sherlock must not treat a shim or an unverified manager response as the underlying trusted executable. When a candidate is a known shim, or its identity cannot be established reliably, stop and ask for the direct executable path; non-interactive clients receive the same actionable failure. A manager may be supported later only with an explicit, tested resolver that verifies the selected native executable and binds its identity and scanner profile to the plan. Recheck those identities at apply and verification; if either changes or cannot be verified, refuse the operation and require a fresh plan.

This is a fail-closed identity policy, not a claim that every native launcher can be recognized as a shim. Scanner discovery and its enforcement are implementation work tracked in [#43](https://github.com/MSBarbieri/sherlock/issues/43).
