package authz

import (
	"maps"
	"slices"
	"strings"
)

// Permission describes one permission for people who put roles together.
type Permission struct {
	ID          string   `json:"id"` // type:action
	Name        string   `json:"name" say:"yes"`
	Description string   `json:"description" say:"yes"`
	Category    string   `json:"category" say:"yes"`
	Resource    string   `json:"resource" say:"yes"`   // what it is about
	Scopes      []string `json:"scopes"`               // where a role must be given for this to count
	Constraint  string   `json:"constraint" say:"yes"` // what else is needed; empty: nothing
	Sensitive   bool     `json:"sensitive"`            // it can widen somebody's access, expose data or lock people out
	App         string   `json:"application"`          // short name of the application whose model has it; empty: Wardreeve's own
	Relations   []string `json:"relations,omitempty"`  // relationships that give the action without a role
}

type about struct {
	name, category string
	sensitive      bool
	constraint     string
}

// words names what Management describes. TestPermissionCatalog keeps the two in step.
var words = map[string]map[string]about{
	"tenant": {
		"read":               {"See the organization", "Organization", false, ""},
		"settings.write":     {"Change settings", "Organization", true, ""},
		"export":             {"Export everything", "Organization", true, "Secrets are never part of an export."},
		"users.read":         {"See people", "People and groups", false, ""},
		"users.write":        {"Manage people", "People and groups", true, "Nobody can reset the sign-in of somebody with roles that they do not hold themselves. Access by relationships, groups or attributes does not count."},
		"users.attributes":   {"Change people's attributes", "People and groups", true, "Policies can read attributes, so this can give access."},
		"groups.read":        {"See groups", "People and groups", false, ""},
		"groups.write":       {"Manage groups", "People and groups", true, "Nobody can pass on roles that they do not hold themselves. Policies and relationships can name groups, so this can give access."},
		"scim":               {"Provision people and groups", "People and groups", true, "Meant for your directory, not for people."},
		"access.read":        {"See who has access", "Roles and access", false, ""},
		"access.write":       {"Give and take roles", "Roles and access", true, "Nobody can give a role with more than they hold themselves."},
		"roles.write":        {"Define roles", "Roles and access", true, "Nobody can put more into a role than they hold themselves."},
		"requests.approve":   {"Approve access requests", "Roles and access", true, "Nobody approves their own request."},
		"reviews.write":      {"Run access reviews", "Roles and access", false, ""},
		"emergency.use":      {"Take emergency access", "Roles and access", true, "Only for roles that allow it. Every use is looked at afterwards."},
		"applications.write": {"Register and delete applications", "Applications", true, ""},
		"connections.read":   {"See identity providers", "Security", false, ""},
		"connections.write":  {"Manage identity providers", "Security", true, "Only owners decide for which email domains a provider speaks."},
		"keys.read":          {"See signing keys", "Security", false, "Private keys are never shown."},
		"keys.write":         {"Manage signing keys", "Security", true, ""},
		"audit.read":         {"Read the audit log", "Security", true, "It holds names and network addresses."},
		"webhooks.write":     {"Manage webhooks", "Security", true, "A webhook sends events of the audit log to an address outside."},
	},
	"application": {
		"use":               {"Use the application", "Applications", false, "Counts only for applications that let in assigned people only."},
		"read":              {"See the application", "Applications", false, ""},
		"write":             {"Change the application", "Applications", true, ""},
		"clients.write":     {"Manage clients", "Applications", true, ""},
		"policies.write":    {"Draft policies", "Policies", false, "A draft decides nothing until somebody publishes it."},
		"policies.approve":  {"Approve policies", "Policies", true, "Nobody approves a version that they worked on."},
		"policies.publish":  {"Publish policies", "Policies", true, "What is published decides at once."},
		"relations.read":    {"See relationships", "Application data", false, ""},
		"relations.write":   {"Change relationships", "Application data", true, "A relationship can give access to an object."},
		"decisions.check":   {"Ask for decisions", "Application data", false, ""},
		"decisions.explain": {"See explanations", "Application data", true, "Explanations show who has access and why."},
		"access.write":      {"Give and take roles in the application", "Roles and access", true, "Nobody can give a role with more than they hold themselves."},
		"requests.approve":  {"Approve requests for the application", "Roles and access", true, "Nobody approves their own request."},
	},
	"group": {
		"read":             {"See a group", "People and groups", false, ""},
		"members.write":    {"Manage a group's members", "People and groups", true, "Members get everything the group has."},
		"access.write":     {"Give and take roles for a group", "Roles and access", true, "Nobody can give a role with more than they hold themselves."},
		"requests.approve": {"Approve requests for a group", "Roles and access", true, "Nobody approves their own request."},
	},
}

var places = map[string][]string{"tenant": {"tenant"}, "application": {"tenant", "application"}, "group": {"tenant", "group"}}
var resources = map[string]string{"tenant": "the organization", "application": "an application", "group": "a group"}

// Permissions describes Wardreeve's own permissions, in the order of their categories.
func Permissions() (out []Permission) {
	for _, typ := range []string{"tenant", "application", "group"} {
		for _, act := range slices.Sorted(maps.Keys(words[typ])) {
			w := words[typ][act]
			out = append(out, Permission{ID: typ + ":" + act, Name: w.name, Description: Management[typ][act], Category: w.category, Resource: resources[typ], Scopes: places[typ], Constraint: w.constraint, Sensitive: w.sensitive})
		}
	}
	slices.SortStableFunc(out, func(a, b Permission) int { return strings.Compare(a.Category, b.Category) })
	return out
}

// Permissions describes the actions of an application's model.
func (m *Model) Permissions(slug, name string) (out []Permission) {
	for _, typ := range slices.Sorted(maps.Keys(m.Types)) {
		for _, act := range slices.Sorted(maps.Keys(m.Types[typ].Actions)) {
			thing := Plain(typ)
			out = append(out, Permission{ID: slug + "." + typ + ":" + act, Name: Plain(act), Category: name, Resource: thing, App: slug, Scopes: []string{"tenant", "application", slug + "." + typ},
				Description: "“" + Plain(act) + "” on every " + strings.ToLower(thing) + " where the role is given", Relations: m.Types[typ].Actions[act], Constraint: "Policies of the application can still refuse."})
		}
	}
	return out
}

// Plain turns an identifier into words: "read_all" becomes "Read all".
func Plain(id string) string {
	s := strings.Join(strings.FieldsFunc(id, func(r rune) bool { return r == '_' || r == '-' || r == '.' }), " ")
	if s == "" {
		return id
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
