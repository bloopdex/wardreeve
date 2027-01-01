# Permissions

Made from the program by `go test ./cmd/wardreeve -run TestDocuments`. What a [role](roles.md) can hold of Wardreeve's own; applications add theirs with the actions of their models.
A server lists both at `GET /api/v1/permissions/catalog`. **!** marks what can widen somebody's access, expose data or lock people out.

## Application data

| Permission | In words | What it allows | Given for |
|---|---|---|---|
| `application:decisions.check` | Ask for decisions | Ask for decisions about any user. | the organization, or one application |
| `application:decisions.explain` | See explanations **!** | See full explanations and the decision log. Explanations show who has access and why. | the organization, or one application |
| `application:relations.read` | See relationships | Read relationships. | the organization, or one application |
| `application:relations.write` | Change relationships **!** | Change relationships. A relationship can give access to an object. | the organization, or one application |

## Applications

| Permission | In words | What it allows | Given for |
|---|---|---|---|
| `tenant:applications.write` | Register and delete applications **!** | Register and delete applications. | the organization |
| `application:clients.write` | Manage clients **!** | Manage its clients and their secrets. | the organization, or one application |
| `application:read` | See the application | See the application, its clients and policies. | the organization, or one application |
| `application:use` | Use the application | Sign in to the application when it requires an assignment. Counts only for applications that let in assigned people only. | the organization, or one application |
| `application:write` | Change the application **!** | Change the application. | the organization, or one application |

## Organization

| Permission | In words | What it allows | Given for |
|---|---|---|---|
| `tenant:export` | Export everything **!** | Export the tenant. Secrets are never part of an export. | the organization |
| `tenant:read` | See the organization | See the tenant, its applications and its roles. | the organization |
| `tenant:settings.write` | Change settings **!** | Change settings, domains and branding. | the organization |

## People and groups

| Permission | In words | What it allows | Given for |
|---|---|---|---|
| `tenant:groups.read` | See groups | See groups. | the organization |
| `tenant:groups.write` | Manage groups **!** | Create, change and delete groups. Nobody can pass on roles that they do not hold themselves. Policies and relationships can name groups, so this can give access. | the organization |
| `tenant:scim` | Provision people and groups **!** | Provision users and groups over SCIM. Meant for your directory, not for people. | the organization |
| `tenant:users.attributes` | Change people's attributes **!** | Change the attributes of users, which policies can read: this can give access. Policies can read attributes, so this can give access. | the organization |
| `tenant:users.read` | See people | See users. | the organization |
| `tenant:users.write` | Manage people **!** | Create, change, suspend and delete users and reset their credentials. Nobody can reset the sign-in of somebody with roles that they do not hold themselves. Access by relationships, groups or attributes does not count. | the organization |
| `group:members.write` | Manage a group's members **!** | Add and remove members. Members get everything the group has. | the organization, or one group |
| `group:read` | See a group | See the group and its members. | the organization, or one group |

## Policies

| Permission | In words | What it allows | Given for |
|---|---|---|---|
| `application:policies.approve` | Approve policies **!** | Approve policy versions. Nobody approves a version that they worked on. | the organization, or one application |
| `application:policies.publish` | Publish policies **!** | Publish, activate and roll back policy versions. What is published decides at once. | the organization, or one application |
| `application:policies.write` | Draft policies | Draft models and policies. A draft decides nothing until somebody publishes it. | the organization, or one application |

## Roles and access

| Permission | In words | What it allows | Given for |
|---|---|---|---|
| `tenant:access.read` | See who has access | See who has which access, and analyse it. | the organization |
| `tenant:access.write` | Give and take roles **!** | Assign and remove roles. Nobody can give a role with more than they hold themselves. | the organization |
| `tenant:emergency.use` | Take emergency access **!** | Take emergency access. Only for roles that allow it. Every use is looked at afterwards. | the organization |
| `tenant:requests.approve` | Approve access requests **!** | Approve access requests. Nobody approves their own request. | the organization |
| `tenant:reviews.write` | Run access reviews | Run access reviews. | the organization |
| `tenant:roles.write` | Define roles **!** | Define roles and separation-of-duties rules. Nobody can put more into a role than they hold themselves. | the organization |
| `application:access.write` | Give and take roles in the application **!** | Assign roles within the application. Nobody can give a role with more than they hold themselves. | the organization, or one application |
| `application:requests.approve` | Approve requests for the application **!** | Approve access requests for the application. Nobody approves their own request. | the organization, or one application |
| `group:access.write` | Give and take roles for a group **!** | Assign roles scoped to the group. Nobody can give a role with more than they hold themselves. | the organization, or one group |
| `group:requests.approve` | Approve requests for a group **!** | Approve access requests for the group. Nobody approves their own request. | the organization, or one group |

## Security

| Permission | In words | What it allows | Given for |
|---|---|---|---|
| `tenant:audit.read` | Read the audit log **!** | Read and verify the audit log. It holds names and network addresses. | the organization |
| `tenant:connections.read` | See identity providers | See identity providers. | the organization |
| `tenant:connections.write` | Manage identity providers **!** | Configure identity providers. Only owners decide for which email domains a provider speaks. | the organization |
| `tenant:keys.read` | See signing keys | See signing keys. Private keys are never shown. | the organization |
| `tenant:keys.write` | Manage signing keys **!** | Rotate and revoke signing keys. | the organization |
| `tenant:webhooks.write` | Manage webhooks **!** | Configure event delivery. A webhook sends events of the audit log to an address outside. | the organization |
