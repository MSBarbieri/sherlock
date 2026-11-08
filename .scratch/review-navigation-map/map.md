# Review navigation and combined apply

Label: wayfinder:map

## Destination

An implementation-ready design for navigating review pages and applying redactions across secret workspaces together, producing one output branch per selected source branch.

## Notes

- This is a planning map; implementation follows the agreed design.
- Use the project's `GLOSSARY.md`; consult grilling and domain-modeling for decisions and prototype for interaction design.
- Agreed starting constraints: persistent navigation between overview, history and redaction, affected branches, and linked values; repository-wide branch selection and apply plan; include distinct values with at least one Redact finding; disclose excluded unreviewed values; explicitly acknowledge conflicting classifications; check every included value against every output branch alongside scanner checks.
- Preserve the existing local-only output model: original refs remain unchanged and nothing is pushed, unless a later decision explicitly changes it.
- The earlier [desktop design map](../sherlock-design/map.md) provides context; this map narrows its review and remediation work and incorporates combined apply.

## Decisions so far

## Not yet specified

- Detailed page states and interaction refinements that emerge from the navigation prototype.
- How to communicate and recover from partial failures, stale data, and verification outcomes in the combined flow, once its operation and scope are defined.
- The final implementation-ready specification and any implementation sequencing that depends on the decisions above.

## Out of scope

- Implementing the design during this planning effort.
- Repository selection and scanning experience, except where their existing results affect review or apply.
