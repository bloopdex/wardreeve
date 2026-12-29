# ADR-023: Temporary access, approvals and reviews are relationships with an end

- Status: **Accepted.**
- Date: 2026-12-29

**Context.** Requests, approvals, emergency access and access reviews usually live in a separate governance product that writes into the identity provider from outside.

**Requirements.** AZ-13 to AZ-16; ended access must end without a job; nobody approves their own request.

**Alternatives.**

| Option | For | Against |
|---|---|---|
| Leave it to a governance product | Less code | The window between two systems that this product exists to close |
| A workflow engine | Flexible | A second place where access is decided |
| Requests that create ordinary role assignments with an end | One graph, one explanation | Fixed workflow: request, N approvals, time |

**Evaluation criteria.** Is access from a request visible to the same check, list and explanation; what happens if the background job stops.

**Evidence.** `TestTemporaryAccess`, `TestApprovalRaces`, `TestEmergency`, `TestApprovedOperation`, `TestReviewAndAnalysis`, `TestExpiryNeedsNoJob`.

**Decision.** An approved request writes a role assignment with an end time, which the decision compares with the clock. A role says whether it can be requested, by how many approvals, for how long, and whether as an emergency. Emergency access is immediate, needs a reason, tells the approvers and stays open until someone else has looked at it. Approval of single operations is counted by the obligation `require_approval`. Reviews list access, and take back what a reviewer withdrew and, if wanted, what nobody decided about.

**Consequences.** Explanations show how somebody got access, whatever the way.

**Risks.** If nobody else can approve, a request waits until it ends after 7 days.

**Reconsider when** users need stages with different approvers: add stages to the role's settings before thinking of a workflow engine.
