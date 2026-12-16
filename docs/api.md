# V-max Server API (v1)

Everything a program needs from a V-max Server lives under `/api/v1`: projects, agent sessions with
live events and approvals, usage, and the organisation's administration. The web app uses the same
API. The full description is served by every server at `/api/v1/openapi.json` (OpenAPI 3.1).

## Quick start

1. In the web app, open **Settings → API keys**, name the key, choose its scopes and create it.
   Copy the key: it is shown only once.
2. Call the API with it:

```bash
export VMAX=https://vmax.example.com
export KEY=vk_…

curl -s -H "Authorization: Bearer $KEY" $VMAX/api/v1/me
curl -s -H "Authorization: Bearer $KEY" $VMAX/api/v1/projects

# Start a session in a project with a first message
curl -s -X POST -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
     -H "Idempotency-Key: $(uuidgen)" \
     -d '{"prompt": "Run the tests and fix what fails"}' \
     $VMAX/api/v1/projects/$PROJECT/sessions          # → {"id": "…", …}

# Follow it live (server-sent events)
curl -N -H "Authorization: Bearer $KEY" $VMAX/api/v1/sessions/$SESSION/events
```

Events are the JSON that `vmax serve` sends (see [PROTOCOL.md](PROTOCOL.md)): the SSE event name
is the notification method (`session/event`, `approval/request`, `plan/request`,
`confirm/request`, `server/answered`, `server/runnerStopped`) and the data its parameters. A
turn ends with a `session/event` whose `event` is `{"type": "agent_status", "agent": "main",
"status": "idle"}`. Answer an approval with:

```bash
curl -s -X POST -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
     -d '{"decision": "once"}' $VMAX/api/v1/sessions/$SESSION/approvals/$REQUEST
```

## Credentials and scopes

| Credential | How | Scopes |
|---|---|---|
| API key | `Authorization: Bearer vk_…`, made in Settings → API keys | Chosen when it is made, among those the member's role allows |
| Terminal token | `vmax login --server` (the CLI and IDE plugins) | `read`, `run` |
| Browser session | The web app's cookie | Everything the member's role allows |

| Scope | Allows |
|---|---|
| `read` | Looking: projects, sessions, events, usage, your keys |
| `run` | Starting and steering sessions, creating and changing your own projects |
| `admin` | Managing the organisation: members, invites, teams, provider keys, policy, the audit log, every project's sharing. Needs an owner or admin role |

A key acts as the member who made it: their sandbox, their budget, their role. If their role
changes, the key's scopes shrink with it; if they are disabled, their keys are revoked. Keys can
be made only from a signed-in browser, never with another key, so a leaked key can be revoked for
good. Keys can expire (30 days to 10 years, or never); only a hash is stored. Admins see and
revoke every key on the admin page (API keys tab) or with `GET /api/v1/api-keys?all=true`.

## Conventions

- **JSON** in and out. Changing calls take a JSON body.
- **Errors**: `{"error": {"code": "not_found", "message": "no such project"}}`. Codes:
  `bad_request`, `unauthorized`, `forbidden`, `not_found`, `conflict`, `rate_limited`,
  `unavailable`, `internal`. An id from another organisation, or a project not shared with you,
  is `not_found`, the same as an id that doesn't exist.
- **Lists**: `{"data": [...], "next_cursor": "…"}`. Pass `?limit=` (1–100, default 50) and
  `?cursor=<next_cursor>` for the next page; `next_cursor` is null on the last page.
- **Idempotency**: send `Idempotency-Key` when starting a session or a task. Repeating the request with the
  same key within 24 hours returns the first answer (with `Idempotent-Replayed: true`) instead of
  starting a second session.
- **Rate limits**: 120 requests a minute per credential (bursts up to 120). Every answer carries
  `RateLimit-Limit`, `RateLimit-Remaining` and `RateLimit-Reset` (seconds until the bucket is
  full); over the limit you get `429` with `Retry-After`.
- **Versioning**: v1 only grows (new endpoints, new fields). A breaking change would be
  `/api/v2`.

## Endpoints

| Area | Endpoints | Scope |
|---|---|---|
| You | `GET /me` | read |
| Projects | `GET /projects` (yours and shared with you; `?all=true` every project, admin), `POST /projects`, `GET`/`PATCH`/`DELETE /projects/{id}`, `GET /projects/{id}/files?q=` | read / run |
| Sessions | `POST /projects/{id}/sessions`, `GET /sessions` (`?project_id=`), `GET`/`PATCH`/`DELETE /sessions/{id}`, `POST /sessions/{id}/messages`, `POST /sessions/{id}/interrupt`, `GET /sessions/{id}/events`, `POST /sessions/{id}/approvals/{request}` | read / run |
| Tasks | `POST /projects/{id}/tasks`, `GET /tasks` (`?project_id=`, `?status=`), `GET /tasks/{id}`, `GET /tasks/{id}/log?after=`, `GET /tasks/{id}/events`, `GET /tasks/{id}/diff`, `POST /tasks/{id}/messages`, `POST /tasks/{id}/approvals/{request}`, `POST /tasks/{id}/cancel`, `DELETE /tasks/{id}?delete_branch=` ([background tasks](tasks.md)) | read / run |
| Usage | `GET /usage?days=` (yours; with admin also the organisation's) | read |
| API keys | `GET /api-keys`, `POST /api-keys` (browser only), `DELETE /api-keys/{id}` | read |
| Administration | `GET /members`, `PATCH /members/{id}`, `GET`/`POST /invites`, `DELETE /invites/{id}`, `GET`/`POST /teams`, `PATCH`/`DELETE /teams/{id}`, `GET /provider-keys`, `PUT`/`DELETE /provider-keys/{provider}`, `GET`/`PUT /policy`, `GET /audit-log` | admin |

Only a project's owner starts sessions in it and works in its folder; people it is shared with
list its sessions. `GET /sessions/{id}` returns the messages when the credential has the `run`
scope, resuming the session in the member's sandbox if needed. Events stream only for a session
that is running: send it a message first to resume it.

Not in the API, on purpose: changing your password, Git tokens, terminal sign-ins and your own
model keys are done in the browser, so an API key can't take over an account.

## Earlier routes

The web app's older `/api/...` routes (without `v1`) still work in this release and will be
removed in a later one. New programs should use `/api/v1` only.
