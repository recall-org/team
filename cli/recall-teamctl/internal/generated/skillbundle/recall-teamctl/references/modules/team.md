# Module `team`

## Source

- Backend: `openapi3`
- Default hostname: `http://127.0.0.1:8080`
- Source kind: `local`
- Files: `openapi.yaml`
- Reproducible: no — follows the local working tree; no immutable revision recorded

## admin

- Description: Tenant administration for groups, users, invites, KMS keys, PII rules, GitHub webhooks, audit logs, and retracted data purges.

### `recall-teamctl admin create-group`

- Summary: Create a corporate repository group
- HTTP: `POST /v1/admin/groups`
- Auth: required; accepts: `bearerAuth (http bearer)` | `sessionCookie (apiKey cookie recall_team_session)`
- Body: required; media type `application/json`
- Flags: none
- Output: response media `application/json`

### `recall-teamctl admin delete-retracted`

- Summary: Permanently delete a retracted session and its forks
- HTTP: `POST /v1/admin/retracted/delete`
- Auth: required; accepts: `bearerAuth (http bearer)` | `sessionCookie (apiKey cookie recall_team_session)`
- Body: required; media type `application/json`
- Flags: none

### `recall-teamctl admin flush-keys`

- Summary: Flush cached DEKs or toggle tenant KMS grant
- HTTP: `POST /v1/admin/flush-keys`
- Auth: required; accepts: `bearerAuth (http bearer)` | `sessionCookie (apiKey cookie recall_team_session)`
- Body: required; media type `application/json`
- Flags: none
- Output: response media `application/json`

### `recall-teamctl admin get-tenant-forge`

- Summary: Get GitHub webhook configuration
- HTTP: `GET /v1/admin/tenant/forge`
- Auth: required; accepts: `bearerAuth (http bearer)` | `sessionCookie (apiKey cookie recall_team_session)`
- Body: none
- Flags: none
- Output: response media `application/json`

### `recall-teamctl admin get-tenant-pii`

- Summary: Get tenant PII redaction patterns
- HTTP: `GET /v1/admin/tenant/pii`
- Auth: required; accepts: `bearerAuth (http bearer)` | `sessionCookie (apiKey cookie recall_team_session)`
- Body: none
- Flags: none
- Output: list path `pii_patterns`; columns `name`, `regex`; response media `application/json`

### `recall-teamctl admin invite-user`

- Summary: Invite a user to the tenant
- HTTP: `POST /v1/admin/invites`
- Auth: required; accepts: `bearerAuth (http bearer)` | `sessionCookie (apiKey cookie recall_team_session)`
- Body: required; media type `application/json`
- Flags: none
- Output: response media `application/json`

### `recall-teamctl admin list-audit-logs`

- Summary: List session read audit logs
- HTTP: `GET /v1/admin/audit-logs`
- Auth: required; accepts: `bearerAuth (http bearer)` | `sessionCookie (apiKey cookie recall_team_session)`
- Body: none
- Flags:
  - `--limit` (query, default `1000`, int64): Maximum number of audit entries to return (1 to 5000, default 1000).
  - `--before-id` (query, int64): Return entries with ID strictly less than this cursor.
- Output: response media `application/json`

### `recall-teamctl admin list-groups`

- Summary: List corporate repository groups
- HTTP: `GET /v1/admin/groups`
- Auth: required; accepts: `bearerAuth (http bearer)` | `sessionCookie (apiKey cookie recall_team_session)`
- Body: none
- Flags: none
- Output: list path `groups`; columns `created_at_ms`, `group_id`, `host_prefix`, `maintainer_only_create`, `member_count`, `project_count`; response media `application/json`

### `recall-teamctl admin list-invites`

- Summary: List tenant invites
- HTTP: `GET /v1/admin/invites`
- Auth: required; accepts: `bearerAuth (http bearer)` | `sessionCookie (apiKey cookie recall_team_session)`
- Body: none
- Flags: none
- Output: list path `invites`; columns `consumed_at_ms`, `email`, `expires_at_ms`, `group_id`, `group_prefix`, `group_role`; response media `application/json`

### `recall-teamctl admin list-users`

- Summary: List tenant users
- HTTP: `GET /v1/admin/users`
- Auth: required; accepts: `bearerAuth (http bearer)` | `sessionCookie (apiKey cookie recall_team_session)`
- Body: none
- Flags: none
- Output: list path `users`; columns `id`, `active`, `created_at_ms`, `email`, `is_admin`, `revoked_at_ms`; response media `application/json`

### `recall-teamctl admin overview`

- Summary: Get tenant administration overview
- HTTP: `GET /v1/admin/overview`
- Auth: required; accepts: `bearerAuth (http bearer)` | `sessionCookie (apiKey cookie recall_team_session)`
- Body: none
- Flags: none
- Output: response media `application/json`

### `recall-teamctl admin revoke-user`

- Summary: Revoke a tenant user
- HTTP: `POST /v1/admin/users/revoke`
- Auth: required; accepts: `bearerAuth (http bearer)` | `sessionCookie (apiKey cookie recall_team_session)`
- Body: required; media type `application/json`
- Flags: none
- Output: response media `application/json`

### `recall-teamctl admin set-project-member`

- Summary: Assign a user role on a project
- HTTP: `POST /v1/admin/projects/members`
- Auth: required; accepts: `bearerAuth (http bearer)` | `sessionCookie (apiKey cookie recall_team_session)`
- Body: required; media type `application/json`
- Flags: none

### `recall-teamctl admin set-tenant-forge`

- Summary: Update GitHub webhook configuration
- HTTP: `POST /v1/admin/tenant/forge`
- Auth: required; accepts: `bearerAuth (http bearer)` | `sessionCookie (apiKey cookie recall_team_session)`
- Body: required; media type `application/json`
- Flags: none
- Output: response media `application/json`

### `recall-teamctl admin set-tenant-pii`

- Summary: Replace tenant PII redaction patterns
- HTTP: `POST /v1/admin/tenant/pii`
- Auth: required; accepts: `bearerAuth (http bearer)` | `sessionCookie (apiKey cookie recall_team_session)`
- Body: required; media type `application/json`
- Flags: none

## health

- Description: Server liveness and readiness checks.

### `recall-teamctl health get`

- Summary: Check server health
- HTTP: `GET /healthz`
- Auth: public
- Body: none
- Flags: none
- Output: response media `text/plain`

## identity

- Description: Invite activation, API identity, and browser session lifecycle.

### `recall-teamctl identity activate`

- Summary: Activate an invite code
- HTTP: `POST /v1/auth/activate`
- Auth: public
- Body: required; media type `application/json`
- Flags: none
- Output: response media `application/json`

### `recall-teamctl identity create-session`

- Summary: Create a browser session from an API token
- HTTP: `POST /v1/auth/session`
- Auth: public
- Body: required; media type `application/json`
- Flags: none
- Output: response media `application/json`

### `recall-teamctl identity create-web-ticket`

- Summary: Create a one-time browser sign-in ticket
- HTTP: `POST /v1/auth/web-ticket`
- Auth: required; accepts: `bearerAuth (http bearer)` | `sessionCookie (apiKey cookie recall_team_session)`
- Body: none
- Flags: none
- Output: response media `application/json`

### `recall-teamctl identity delete-session`

- Summary: Sign out and revoke the browser session
- HTTP: `DELETE /v1/auth/session`
- Auth: required; accepts: `bearerAuth (http bearer)` | `sessionCookie (apiKey cookie recall_team_session)`
- Body: none
- Flags: none

### `recall-teamctl identity get-session`

- Summary: Get the current authenticated session
- HTTP: `GET /v1/auth/session`
- Auth: required; accepts: `bearerAuth (http bearer)` | `sessionCookie (apiKey cookie recall_team_session)`
- Body: none
- Flags: none
- Output: response media `application/json`

### `recall-teamctl identity me`

- Summary: Get current user profile and accessible projects
- HTTP: `GET /v1/me`
- Auth: required; accepts: `bearerAuth (http bearer)` | `sessionCookie (apiKey cookie recall_team_session)`
- Body: none
- Flags: none
- Output: response media `application/json`

### `recall-teamctl identity redeem-session-ticket`

- Summary: Redeem a one-time browser sign-in ticket
- HTTP: `POST /v1/auth/session/ticket`
- Auth: public
- Body: required; media type `application/json`
- Flags: none
- Output: response media `application/json`

## lineage

- Description: Pull request and commit AI session lineage lookup.

### `recall-teamctl lineage get-commit`

- Summary: Get commit AI session and pull request lineage
- HTTP: `GET /v1/commits/{commit_sha}/lineage`
- Auth: required; accepts: `bearerAuth (http bearer)` | `sessionCookie (apiKey cookie recall_team_session)`
- Body: none
- Flags:
  - `--commit-sha` (path, required): Git commit SHA or prefix (7 to 64 hexadecimal characters).
- Output: response media `application/json`

### `recall-teamctl lineage get-pull-request`

- Summary: Get pull request AI session lineage
- HTTP: `GET /v1/projects/{project_id}/pulls/{pr_number}/lineage`
- Auth: required; accepts: `bearerAuth (http bearer)` | `sessionCookie (apiKey cookie recall_team_session)`
- Body: none
- Flags:
  - `--project-id` (path, required): Unique project identifier.
  - `--pr-number` (path, required, int64): Pull request number within the project.
- Output: response media `application/json`

## projects

- Description: Repository project discovery, enablement, and project detail views.

### `recall-teamctl projects enable`

- Summary: Enable or register a repository project
- HTTP: `POST /v1/projects/enable`
- Auth: required; accepts: `bearerAuth (http bearer)` | `sessionCookie (apiKey cookie recall_team_session)`
- Body: required; media type `application/json`
- Flags: none
- Output: response media `application/json`

### `recall-teamctl projects get`

- Summary: Get project details, pull requests, and sessions
- HTTP: `GET /v1/projects/{project_id}`
- Auth: required; accepts: `bearerAuth (http bearer)` | `sessionCookie (apiKey cookie recall_team_session)`
- Body: none
- Flags:
  - `--project-id` (path, required): Unique project identifier.
- Output: response media `application/json`

### `recall-teamctl projects list`

- Summary: List accessible projects
- HTTP: `GET /v1/projects`
- Auth: required; accepts: `bearerAuth (http bearer)` | `sessionCookie (apiKey cookie recall_team_session)`
- Body: none
- Flags: none
- Output: columns `canonical_remote`, `effective_role`, `group_prefix`, `project_id`, `slug`, `visibility`; response media `application/json`

## query

- Description: Federated encrypted session, message, and file history search.

### `recall-teamctl query execute`

- Summary: Execute a federated team query
- HTTP: `POST /v1/query`
- Auth: required; accepts: `bearerAuth (http bearer)` | `sessionCookie (apiKey cookie recall_team_session)`
- Body: required; media type `application/json`
- Flags: none
- Output: response media `application/json`

## sessions

- Description: Decrypted session transcript viewing and retraction.

### `recall-teamctl sessions get`

- Summary: Get decrypted session detail and transcript
- HTTP: `GET /v1/projects/{project_id}/sessions/{session_id}`
- Auth: required; accepts: `bearerAuth (http bearer)` | `sessionCookie (apiKey cookie recall_team_session)`
- Body: none
- Flags:
  - `--project-id` (path, required): Unique project identifier.
  - `--session-id` (path, required): Unique session identifier.
- Output: response media `application/json`

### `recall-teamctl sessions retract`

- Summary: Retract a session from team search and lineage
- HTTP: `POST /v1/projects/{project_id}/sessions/{session_id}/retract`
- Auth: required; accepts: `bearerAuth (http bearer)` | `sessionCookie (apiKey cookie recall_team_session)`
- Body: none
- Flags:
  - `--project-id` (path, required): Unique project identifier.
  - `--session-id` (path, required): Unique session identifier.
- Output: response media `application/json`

## workspace

- Description: Member workspace dashboard overview.

### `recall-teamctl workspace dashboard`

- Summary: Get member workspace dashboard
- HTTP: `GET /v1/dashboard`
- Auth: required; accepts: `bearerAuth (http bearer)` | `sessionCookie (apiKey cookie recall_team_session)`
- Body: none
- Flags: none
- Output: response media `application/json`
