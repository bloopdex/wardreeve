package aegis
import rego.v1

default allow := false

allow if {
	permit
	not deny
}

permit if {
	"approvers" in input.principal.groups
	input.resource.viewers in input.principal.groups
	input.principal.tenant == input.resource.tenant
	input.principal.department == input.resource.department
	input.resource.state == "submitted"
	input.context.aal >= 2
	approval_ok
}

approval_ok if input.resource.amount <= 10000
approval_ok if input.context.approvals >= 1

deny if input.resource.legalHold
deny if input.principal.id == input.resource.submitter
deny if not input.context.deviceTrusted
