# Continuous integration

Status: **proposed, not yet run on GitHub.** The workflow below is validated locally only
(`actionlint`, `scripts/test_ci_workflow.py`, `scripts/verify.sh`). It becomes a claim only after a
recorded run on GitHub. The first slice of ADR-0009 and AC21; it adds no feature and no deployment.

## What runs

[`.github/workflows/verify.yml`](../../.github/workflows/verify.yml) is the only workflow. It runs
[`scripts/verify.sh`](../../scripts/verify.sh), the same command the owner runs locally, on every
pull request and on pushes to `main`. Nothing else is duplicated: the workflow does not restate any
gate, so a gate added to `verify.sh` is in CI automatically.

| Concern | Choice | Why |
|---|---|---|
| Permissions | `permissions: {}` for the workflow; the job asks for `contents: read` | Nothing can write to the repository, issues, packages or checks |
| Trigger | `pull_request` and `push` to `main`; never `pull_request_target` or `workflow_run` | A pull request's code never meets a privileged token. Fork pull requests get a read-only token and no secrets |
| Secrets, environments, deployment | None | Nothing is published or deployed |
| Actions | One, `actions/checkout`, pinned to the full commit `3d3c42e5aac5ba805825da76410c181273ba90b1` (tag v7.0.1; the commit is signed, in the action's `main` history, and was verified on 2026-12-12) | An immutable reference. No third-party action is used; `uv` is downloaded from its release and checked against a pinned SHA-256 instead |
| uv | Release archive `uv-x86_64-unknown-linux-gnu.tar.gz` of **0.13.10**, downloaded over HTTPS and checked with `sha256sum --check --strict` against a digest pinned in the workflow (`bf65ac1a…4526c`) | 0.13.10 is the first release fixed for [GHSA-vjvj-3m3f-fgmm](https://github.com/astral-sh/uv/security/advisories/GHSA-vjvj-3m3f-fgmm) (uv 0.1.29 to 0.13.9 can install different ZIP contents than pip; rated low). `scripts/test_ci_workflow.py` fails for an older version or a different digest |
| Python and dependencies | `.python-version` (3.14.10) installed by `uv`; `uv.lock` honoured through `--frozen`; no cache | Same interpreter and versions as local runs, and no cache that could carry state between runs |
| PostgreSQL | Not declared in the workflow | `tests/integration/conftest.py` starts its own Testcontainers PostgreSQL and `scripts/smoke.sh` its own Compose project, both from the image pinned by digest in `compose.yaml`. A service container would duplicate them |
| Coverage | Unchanged: `--cov-fail-under=90` in `verify.sh` | CI cannot lower it; a test checks that the line is still there |
| Time | `timeout-minutes: 30`; concurrent runs for one pull request are cancelled | A hung container cannot run for six hours |
| Cleanup | Testcontainers and the smoke script remove their containers; a final `if: always()` step removes any test container left; the runner is discarded | Reliable on failure and cancellation |

## Signed history under CI

`scripts/check_history.py` (ADR-0013) checks every commit and fails closed on a shallow clone, so
the job checks out **full history** (`fetch-depth: 0`). For a pull request it checks out the
**head commit**, not GitHub's synthetic merge commit, because GitHub signs that commit itself and
the gate would reject it. The gate still tests the commits that would be merged.

The gate needs the public key to report `G`. [`ci/trusted-signing-key.asc`](../../ci/trusted-signing-key.asc)
holds only the owner's current **public** key (ed25519, expires 2028-11-11). The workflow imports it,
requires its fingerprint to equal the value pinned in the workflow, and marks only that fingerprint
trusted. `scripts/test_ci_workflow.py` fails if the pinned fingerprint, the key file and
`CURRENT_KEY_FINGERPRINT` in `check_history.py` ever differ. **The retired key is never imported**: its commits stay
`E` and are accepted only inside the ADR-0013 boundary (`e436568`). Nothing in `check_history.py` was changed.

## Local validation, and what is not proven

Validated locally on the proposed commit's parent `f84ea12`: `actionlint`; the workflow policy
test; the key-trust step replayed against an empty, throwaway GnuPG home (history check passes
with only the public key and its trust); `scripts/verify.sh --fast`; the full `scripts/verify.sh`
with Docker. **Not proven until a GitHub run:** that the hosted runner image provides what the
steps assume (Docker, `gpg`, `curl`), that Docker Hub rate limits do not stop the image pull, and
that the check is named `verify`.

## Hosted validation still required

Nothing below has happened on GitHub. Before this is described as working, record a run (URL, commit, date) that shows:

1. The `verify` job starts on a pull request and on a push to `main`, and its check is named exactly `verify`.
2. The runner image provides Docker, `gpg` and `curl`, and the Docker Hub pull succeeds (or the rate limit is handled).
3. The uv download passes the pinned digest check, `uv --version` reports 0.13.10, and `uv python install` obtains the version in `.python-version`.
4. The full-history checkout, the key import and `scripts/check_history.py` pass on the pull request head commit.
5. `scripts/verify.sh` passes end to end, including coverage and the smoke test.
6. After the first run, the ruleset in the branch-protection proposal is applied and a pull request that fails `verify` cannot be merged.

## Independent acceptance of the application pull requests

Recorded from the coordinator's independent review, not re-derived here. GitHub references were confirmed by the coordinator.

| Pull request | Head | Base | State |
|---|---|---|---|
| #1 | `f84ea12` | `e436568` | Open, mergeable. Accepted (PASS) |
| #2 | `1a7e4df` | `f84ea12` | Open, mergeable. Accepted (PASS) |

Hosted CI has not run for either. This change set (the CI workflow) was reviewed as CONDITIONAL PASS; the one blocking finding, the vulnerable uv 0.13.8 pin, is corrected above. The branch-protection design in [BRANCH_PROTECTION_PROPOSAL.md](BRANCH_PROTECTION_PROPOSAL.md) is unchanged and remains a proposal until the hosted checks above exist.

## Known limits

- A pull request can change the workflow, the key file and the pinned fingerprint in the same
  change. CI is therefore **evidence for review, not an authority**: protect `main` and review
  changes to `.github/`, `ci/` and `scripts/check_history.py` (see the branch-protection proposal).
- The key file must be replaced before 2028-11-11, or the history gate fails closed.
- Anonymous Docker Hub pulls are rate-limited per runner address.
- `actions.lock` (ADR-0009) is not generated: the one action has no transitive references. Revisit when a second action is added.
- No Dependabot, scanner, SBOM or release job: those are P5.
