// Representative request from the brief (section 4.2): one decision that needs role, relationship,
// attributes, business state, assurance, device trust, explicit denials and an approval requirement.
@id("approve")
permit(principal, action == Action::"approve", resource)
when {
  principal in Group::"approvers" &&
  principal in resource.viewers &&
  principal.tenant == resource.tenant &&
  principal.department == resource.department &&
  resource.state == "submitted" &&
  context.aal >= 2 &&
  (resource.amount <= 10000 || context.approvals >= 1)
};
@id("deny-legal-hold")
forbid(principal, action, resource) when { resource.legalHold };
@id("deny-self-approval")
forbid(principal, action == Action::"approve", resource) when { principal == resource.submitter };
@id("deny-untrusted-device")
forbid(principal, action, resource) unless { context.deviceTrusted };
