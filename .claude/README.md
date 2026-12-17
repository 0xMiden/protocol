# Claude Code in this repo

The `/work` command, lifecycle hooks, review agents, skills, and settings are
all committed here under `.claude/`, so they come with the clone - no Claude
config to copy in. Skills live in `.agents/skills/` so other agents can read
them too; `.claude/skills` is a symlink to it. The hooks need the usual toolchain
on the host: Python 3, the `claude` and `gh` CLIs (authenticated), and `make` / the
Rust toolchain.

## The `/work` flow

1. **Clone the repo.** The committed `.claude/` wires up hooks, skills,
   agents, and the command automatically.
2. **Start a session** in bypass-permissions mode so Claude isn't stopped for
   per-action approvals:

   ```bash
   claude --permission-mode bypassPermissions
   ```

   Recommended: add `--worktree` so the session runs in its own git worktree
   (parallel agents don't collide) and `--tmux` so it runs inside tmux (the run
   survives disconnects on a remote/cloud host; `--tmux` requires `--worktree`).
   For example:

   ```bash
   claude --permission-mode bypassPermissions --worktree issue-1234 --tmux
   ```
3. **Run `/work <issue-number>`** and plan it out together. The command
   checks open PRs for overlapping work, then starts in plan mode and
   writes no code until you approve. Base defaults to `next`
   (`--base <branch>` to override).
4. **Let it work.** Claude implements the plan and opens a **draft** PR when
   it's ready.
5. **Review the PR on GitHub.** If changes are needed, tell Claude to apply
   them. When the feedback reflects a reusable convention, also have Claude
   codify it as a skill under `.agents/skills/` or a hook under `.claude/` -
   ideally as a separate PR for the Claude setup, kept apart from the feature
   work.

## Guardrails

Hooks in `settings.json` enforce quality at the commit, push, and PR boundaries:

- `pre_push_lint_test` - runs `make lint` and then `make test` before any
  push, in the worktree being pushed. Lint runs once per push rather than
  before every commit because it takes minutes; if it changes files, the
  push is blocked until those changes are committed.
- `pre_pr_draft` - every PR must be created with `--draft`; a human promotes
  it to ready-for-review.
- `pre_pr_review` and `post_commit_review` - run the code-reviewer and
  security-reviewer agents before PR creation and after every commit. On a
  Critical/Important/Warning finding, `pre_pr_review` blocks PR creation;
  `post_commit_review` can't undo a commit already made, so it halts the
  agent until the finding is fixed and the commit amended.
- `post_pr_create_changelog` - classifies the diff and either requires a
  `.changelog/unreleased/` entry or applies the `no changelog` label.

## Contents

- `commands/work.md` - the `/work` command.
- `hooks/` - the lifecycle hooks above (plus their tests).
- `agents/` - code-reviewer, security-reviewer, changelog-manager.
- `skills/` - symlink to `../.agents/skills/`, the Miden Assembly (`.masm`)
  authoring conventions.
- `settings.json` - wires the hooks to tool events.
