# Branch protection proposal

Status: **proposal only. Nothing has been applied to GitHub.** It assumes
[`docs/engineering/CI.md`](CI.md) has run green at least once, so the check name exists.

## Constraints that shape it

1. **Signed history (ADR-0013).** `check_history.py` accepts commits signed by the owner's key (`G`)
   and the 115 retired-key commits (`E`) only inside the boundary. GitHub's merge button creates
   commits signed by GitHub: *Merge commit*, *Squash* and *Rebase* all fail the gate, and a rebase
   would also change the hashes of the owner's signed commits. **Merging must therefore be a
   fast-forward of commits the owner signed**, or a merge commit the owner signs locally.
2. Solo maintainer: nobody can approve the owner's pull request.
3. Public repository, so Actions and rulesets are available. Secret scanning, push protection and
   Dependabot security updates are already enabled (read 2026-12-12). `main` is unprotected.

## Proposed rulesets on `main`

**Ruleset A, `main-integrity`: no bypass for anyone.** Blocks deletion; blocks non-fast-forward
updates (force pushes); requires the status check `verify` (strict: the branch must be up to date);
requires verified signatures. Retired-key commits already in `main` are not re-evaluated; confirm
on the first push, and drop *required signatures* if GitHub rejects the first fast-forward for that
reason, since `check_history.py` enforces the signature policy anyway.

**Ruleset B, `main-review`: the owner may bypass.** Requires a pull request with **0** approving
reviews (a solo owner cannot approve their own), resolved conversations, and no stale-approval
carry-over. Bypass actor: repository admin (the owner). Everyone else must use a pull request.
With A and B split, the owner's bypass skips only the pull-request requirement, never the checks,
history or force-push rules, and the owner can fast-forward `main` to a commit that already passed `verify`.

```json
[
  {
    "name": "main-integrity",
    "target": "branch",
    "enforcement": "active",
    "conditions": { "ref_name": { "include": ["~DEFAULT_BRANCH"], "exclude": [] } },
    "bypass_actors": [],
    "rules": [
      { "type": "deletion" },
      { "type": "non_fast_forward" },
      { "type": "required_signatures" },
      { "type": "required_status_checks",
        "parameters": { "strict_required_status_checks_policy": true,
                        "required_status_checks": [ { "context": "verify" } ] } }
    ]
  },
  {
    "name": "main-review",
    "target": "branch",
    "enforcement": "active",
    "conditions": { "ref_name": { "include": ["~DEFAULT_BRANCH"], "exclude": [] } },
    "bypass_actors": [ { "actor_type": "RepositoryRole", "actor_id": 5, "bypass_mode": "always" } ],
    "rules": [
      { "type": "pull_request",
        "parameters": { "required_approving_review_count": 0,
                        "dismiss_stale_reviews_on_push": false,
                        "require_code_owner_review": false,
                        "require_last_push_approval": false,
                        "required_review_thread_resolution": true } }
    ]
  }
]
```

Linear history is **not** required, because the owner's locally signed merge commit is allowed.
`actor_id: 5` is the built-in Admin role; confirm it against the live API before applying. Apply
with `gh api --method POST repos/ZakariaAitAli/shiptrace/rulesets --input <file>`, one object per call.

## Repository settings to pair with it

Actions: require actions to be pinned to a full commit SHA; default workflow token read-only;
approval required for all outside-collaborator pull-request runs; no Actions-created pull requests.
Merge button: allow *merge commits* only if the owner wants it for non-`main` use; for `main`,
merges are performed locally (below).

## Bootstrap without a deadlock

The required check does not exist until the workflow has run once, so the rulesets come **last**.
CI also has to sit above the ADR-0013 rotation commit, because the pre-rotation checker at
`e436568` rejects any commit signed with the current key (reproduced in a scratch clone).

1. Owner reviews and signs the CI commit `c1`, which sits on PR #1's head `f84ea12`.
2. Push `ci/m1-verify` and open PR #3 with base `feat/deployment-read-routes`. CI runs for the first time, on PR #1 plus `c1`.
3. If green, fast-forward `feat/deployment-read-routes` to `c1`. PR #3 closes as merged, PR #1 gains the workflow and runs CI on its own head.
4. Review PR #1; when `verify` is green, fast-forward `main` to the PR #1 head. PR #1 closes as merged with its signed commits unchanged.
5. Enable ruleset A, then B. The check `verify` now exists.
6. PR #2 (`1a7e4df`, based on `f84ea12`): merge `main` into its branch with a **signed local merge commit**, so its head contains `c1` and the key file; push; CI runs. Retarget PR #2 to `main`.
7. When green and reviewed, fast-forward `main` to the PR #2 head.

Each push, merge and retarget is a remote change and needs the owner's explicit approval. No step
rewrites or re-signs an existing commit.

## Owner decisions

- Fast-forward and local signed merges (recommended) versus allowing GitHub-signed merge commits, which needs a deliberate, reviewed change to `check_history.py`: **not recommended**, it widens the boundary.
- Whether to keep *required signatures* in ruleset A (see above).
- PR #3 for CI, or add `c1` straight to PR #1.
