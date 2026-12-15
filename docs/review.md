# Pull request reviews

`vmax review` reviews the changes on a branch and reports problems with the file, the line, how
bad they are, and how to fix them. It runs anywhere: in your terminal before you push, or in CI
on every pull request, where it posts a GitHub review with inline comments.

## In your terminal

```
vmax review                      # this branch against origin's default branch, including uncommitted changes
vmax review --base release/2.4   # against another branch or commit
vmax review --focus "the new retry logic"
vmax review --json               # machine-readable findings
vmax review --fail-on high       # exit status 1 if there is a high-severity finding
```

The reviewer is the agent in **plan mode**. It can read files, search and run read-only
commands such as `git diff`, but it cannot edit, run other commands or use the network. It
reports only problems it can explain with a concrete failure scenario, with no style nits.
`-m` picks the model, for example `vmax -m openai/gpt-5 review`.

## On every pull request (GitHub Actions)

Add `.github/workflows/vmax-review.yml`:

```yaml
name: V-max review
on:
  pull_request:
    types: [opened, synchronize, ready_for_review]
permissions:
  contents: read
  pull-requests: write
jobs:
  review:
    if: ${{ !github.event.pull_request.draft }}
    runs-on: ubuntu-latest
    steps:
      - uses: nemakir92/vmax@v0.19.0
        with:
          anthropic-api-key: ${{ secrets.ANTHROPIC_API_KEY }}
          # model: openai/gpt-5           (and openai-api-key: ...)
          # fail-on: high                 (make the check fail on high-severity findings)
          # focus: security and error handling
```

Each run posts one review on the pull request:

- a summary of the change and its risk, with the number of findings by severity;
- an inline comment on each finding whose line is part of the diff;
- a list of findings outside the changed lines, in the summary.

When new commits arrive, the review runs again but **does not repeat** findings it already left
on the pull request. Each comment carries a hidden fingerprint of its file and title.

### Inputs

| Input | Default | Meaning |
|---|---|---|
| `model` | `anthropic/claude-sonnet-5-5` | the reviewing model |
| `anthropic-api-key`, `openai-api-key`, `openrouter-api-key` | | the key for the model's provider |
| `fail-on` | (never) | `high`, `medium` or `low`: fail the check at that severity or worse |
| `focus` | | what to pay extra attention to |
| `max-turns` | `60` | most agent steps |
| `version` | the action's tag | V-max version to install |
| `checkout` | `true` | check out the PR head with full history (set `false` if your job already does) |
| `github-token` | `github.token` | token used to post the review |

Without the action, the same in any CI with a checkout and the `vmax` binary:

```
GITHUB_TOKEN=... vmax -m anthropic/claude-sonnet-5-5 review --github --pr 123
```

`GITHUB_REPOSITORY`, `GITHUB_EVENT_PATH` and `GITHUB_BASE_REF` are read when present (GitHub
Actions sets them). `GITHUB_API_URL` points at GitHub Enterprise Server.

## Security

- **The agent never has the GitHub token.** V-max posts the review itself, after the agent has
  finished, from the agent's structured findings. Inside the review, shell commands get an
  environment without tokens, and plan mode blocks edits, network access and commands with side
  effects.
- **Pull request content is untrusted.** The reviewer is told to treat the diff, commit messages
  and comments as data. Even if a pull request manipulates the reviewer, the worst case is a
  misleading comment, not leaked secrets or changed code.
- **Forks.** With the `pull_request` trigger, GitHub gives workflows from forks no secrets, so
  the action skips reviews of fork pull requests (with a notice) for lack of an API key. Don't switch to
  `pull_request_target` to get around this unless you understand the risk: it runs with your
  secrets.
- The token is only sent to `https` API URLs, and requests don't follow redirects.
