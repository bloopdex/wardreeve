# Roles and permissions

A **permission** allows one thing, such as *See people* (`tenant:users.read`). A **role** is a bundle of them with a name that people understand, such as "Support team". You give roles, never
single permissions, and you give them for a **place**: the whole organization, one application, one group or one object.

How a decision is made of all this is in the [authorization model](README.md). Every permission of Wardreeve's own is in the [list](permissions.md).

## Three kinds of permissions

| Kind | Examples | Where they come from |
|---|---|---|
| Administering the organization | *Manage people*, *Read the audit log* | Built in |
| Administering an application or a group | *Publish policies*, *Manage a group's members* | Built in; can be given for one application or group |
| Doing something in an application | *Read* a document, `docs.document:read` | The actions in the [model](README.md#the-model) of the application, as soon as a version is published |

## Roles that are there

| Role | For |
|---|---|
| Owner | Everything, **including the data of all applications**. Few people |
| Admin | Everything in Wardreeve, not the data of applications |
| User admin | People, groups and their roles |
| App admin | Applications and their policies; can be given for one application |
| Auditor | Reads everything, changes nothing |
| Approver | Decides requests for access |
| Group admin | The members of a group; give it for that group |
| App user | May sign in to an application that lets in only people with a role |

They cannot be changed. *Duplicate* makes one of your own from them.

## Make a role

*Roles*, *New role*:

1. **Name.** Name it after what people do, not after what it permits. You can start from another role.
2. **Scope.** What it is about. The next step shows only the permissions of that.
3. **Permissions.** In groups, with a search, each in words, with what else it needs. **Sensitive** ones can widen somebody's access, expose data or lock people out. *Everything in …* also takes in what
   is added later. A role can contain other roles, and changes with them.
4. **Requests.** Whether people can ask for the role themselves, how many must agree, for how long at most, and whether it can be taken at once in an emergency, which is looked at afterwards.
5. **Review.** What it permits in the end, with everything from contained roles, and a warning if that is much. When you change a role, it says what is new, what goes, and how many hold it: they are
   all affected at once.

You cannot put more into a role than you hold yourself.

## Assign it

*Roles*, *Assignments*, *Assign role*: to whom (people or groups), which role, where, and until when. Give roles to groups and put people into groups; then somebody new needs one step. For a day's work, give it an end. In a script:

```sh
wardreeve role assign support ada --on application:docs --for 8h
```

A place counts for everything inside: a role for an application counts for all its objects, one for a folder for the documents in it, if the model says that they inherit.

The page of a role shows who has it, where it can be given, what contains it, and its history. The menu beside an assignment shows who would lose what, before you remove it.

## Keep it small

- *Governance*, *Insights* finds access that nobody uses, roles that give the same twice, and ways in which somebody could give themselves more. Also:
  - **Clients that nobody uses**, and secrets that are older than a year and never end. It says so only after Wardreeve has recorded their use for long enough, and never of clients that [nobody registered](../integrations/mcp.md).
  - **Permissions for something that is not there**: the role names an application, type or action that no longer exists. They open nothing now. They would if something got that name again, which is why you should remove them.
  - **Relationships that no longer fit the model**, after a new version was published.
- *Separation of duties* says which roles nobody may hold together, through groups too.
- *Reviews* ask the people responsible, at regular times, whether each one is still needed.
- *Explorer*, *What somebody has*, lists everything of one person: direct, through groups, and what ends by itself.

## In code

Policies and tokens name a role by its **short name** (`support_team`), which never changes; the title can. The page of the role shows it.

```sh
wardreeve api PUT roles/support_team '{"description": "Helps customers", "permissions": ["tenant:users.read", "docs.document:read"], "includes": [], "settings": {"title": "Support team"}}'
```

The meaning of roles did not change with the new pages: whoever used the API or built-in names before gets the same answers.
