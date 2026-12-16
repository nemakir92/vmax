# Background tasks

A task is an agent working on its own: you say what to do, it works in **its own copy of a
project, on a new branch**, and you come back when it's done, or when it needs you. Your own
checkout and your chat sessions aren't touched, so several tasks and your own work can go on at
the same time.

Open **Tasks** from the web app's sidebar (or go to `/tasks`). The board has five columns:
*Waiting for you*, *Running*, *Queued*, *Done*, and *Stopped or failed*.

## Starting a task

Click **New task**, pick a project, say what the agent should do and choose how much it may do
without asking:

| Mode | What it does |
|---|---|
| Edit files without asking (`accept-edits`, the default) | Edits files on its branch. Commands and other actions still ask |
| Ask before every change (`default`) | Asks before each edit and command |
| Plan first (`plan`) | Writes a plan; you approve it before it changes anything |

Only the modes your organisation allows are accepted. The project must be a **Git repository with
at least one commit**: the task's branch starts from the commit you have checked out.

## What happens

1. The task is **queued**. It starts when the server has room (`tasks.max_parallel`, 4 by default)
   and your organisation is under its limit of tasks at once, if it has one.
2. V-max makes a Git worktree of the project in `.vmax-tasks/<task>` in your workspace, on the
   branch `vmax/task-<id>`, and starts a sandbox for the task. It is a sandbox like your own, with
   the same limits, internet allowlist, model gateway and budget, but a separate process or container
   with its own token.
3. The agent works. When it needs an answer (an approval, a plan, a question) the task moves to
   **Waiting for you**. Answer on the card, or with the API. The board's tab title shows `(!)`
   while something waits.
4. When the agent finishes, anything it left uncommitted is committed on the branch. The card shows
   the agent's summary, the files changed, the diff and the cost.

The task's sandbox stops when the run ends. The worktree stays, so you can follow up.

## After a task

- **Review:** open the card, read the summary and click **Show the diff**.
- **Merge:** in a chat in the same project, ask V-max to merge `vmax/task-…`. Or push the branch
  and open a pull request. The branch is an ordinary branch of your repository.
- **Follow up:** send a message on the card ("also update the README"). The task runs again in the
  same worktree and the same conversation, and its new commits go on the same branch.
- **Remove:** **Remove** deletes the worktree and keeps the branch. **Remove with its branch** also
  deletes the branch.

**Stop** ends a queued or running task. Its work so far is committed on the branch, marked as
unfinished.

## Who sees tasks

A task belongs to the project it runs in. You see your own tasks, and tasks in projects shared with
your team or organisation, including their log and diff. Only the person who made a task can
answer it, follow up, stop or remove it. An admin (with the admin scope) can stop anyone's task. Other
organisations see nothing. Disabling a member stops their running tasks; their queued tasks fail.

Every step is in the organisation's audit log: `task-created`, `task-started`, `task-done`,
`task-failed`, `task-stopped`, `task-stop` and `task-removed`.

## Limits

| Setting | Where | Default |
|---|---|---|
| Tasks running at once on the server | `tasks.max_parallel` in `server.json` | 4 |
| Longest a task may work in one run | `tasks.max_minutes` | 60 |
| Longest a task waits for an answer | `tasks.input_wait_minutes` | 60 |
| Tasks one organisation may run at once | `vmax server org limits <slug> --tasks N` | No limit (2 in the saas profile) |
| Tasks one member may have queued or running | Fixed | 50 |

A task that goes over a time limit is stopped and marked failed, with what it did so far committed.
If the server restarts while tasks run, they are marked stopped. Send a message to continue one.

## Security

- A task runs as its author, in a sandbox with exactly their rights: their workspace, their model
  access and budget, their organisation's policy and internet allowlist.
- Git commands for a task (making the worktree, committing, the diff, removing it) run **inside the
  author's sandbox** (`vmax task-git`), never in the server. A repository's own settings (hooks,
  `core.fsmonitor`, filters) can make Git run commands, and the server never runs code a sandbox
  could have written.
- The task's gateway token works only while its sandbox runs. Its Git settings file is its own.

## API

Everything on the board is in API v1. See [the API](api.md).

```bash
# Queue a task
curl -s -X POST $URL/api/v1/projects/$PROJECT/tasks -H "Authorization: Bearer $KEY" \
  -H 'content-type: application/json' -d '{"prompt": "Fix the flaky date test"}'

# Follow it (server-sent events: task/status, task/log, session/event, task/end)
curl -N $URL/api/v1/tasks/$TASK/events -H "Authorization: Bearer $KEY"

# Its changes
curl -s $URL/api/v1/tasks/$TASK/diff -H "Authorization: Bearer $KEY"
```
