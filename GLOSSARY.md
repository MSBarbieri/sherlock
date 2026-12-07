# Sherlock

Language for reviewing possible secrets in repository history.

## Language

**Finding**:
A potential secret at a particular location in repository history, supported by one or more scanner reports.

**Secret workspace**:
An investigation within a repository that brings together findings for the same nonempty detected value. Each finding retains its own review decision.

**Scanner report**:
A scanner's evidence that a location may contain a secret. Multiple reports can support the same finding.

**Proposed decision**:
A tentative decision for a finding, kept separately from its accepted review.

**False positive**:
A developer's decision that a finding does not represent a secret requiring remediation.

**Accepted risk**:
A developer's decision to acknowledge a finding without remediating it at that time.

**Redaction plan**:
A proposed set of finding decisions and redactions for selected repository branches, prepared for a person's review before execution.

**Source branch**:
A repository branch selected as input to a redaction plan.

**Redacted branch**:
A branch containing the rewritten history produced from a source branch by applying a redaction plan.

**Branch replacement**:
The deliberate update of a local source branch to the verified history of its corresponding redacted branch.

**Recovery reference**:
A retained reference to a local source branch's original history before a branch replacement.

**Apply operation**:
An attempt to execute a redaction plan and verify the resulting redacted branches.

**Restore operation**:
The deliberate reversal of a branch replacement using its recovery references.
