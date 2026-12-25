# Enforceable exec — design

Status: adopted 2026-12-25 by Yum; amended same day after two external
reviews (adjudicated, fixes folded in). Local only; nothing here is
implemented or deployed yet.

## 1. Verdict

Make `alloy-ts/shell` the only exec path. "Host spawn impossible" means,
precisely: the only spawns are rule-approved spawns through shell; the
gateway's own host-spawn branch is hard-refused, then deleted. The
allowlist is a canonical JSON rule-set in this repo, SHA-256 hashed,
accepted only with an owner approval fact for that exact hash, issued
under alloy-ts/verify's adopted approval-signatures v0.3. The allowlist
check runs **before** the risk classifier, so a non-allowlisted command
is denied exit 126 immediately and never reaches approval-pending.
Gateway startup refuses exec unless the sandbox loads, the
rule-set/approval validates, and a denied canary returns exit 126 with
`outcome=denied_not_permitted`. Every run and denial writes intent and
outcome receipts binding command hash, executor kind, shell package
digest, rule-set hash, approval id, and exit/refusal code. Slice 1
ships an empty allowlist (builtins only — remote `git`/`container` stop
until individually approved) and proves `curl --version` through the
gate returns 126.

Boundary split: shell owns the enforcement mechanism; verify owns
policy/audit authority (approval facts, revocation); infra/claw + gate
owns deployment onto Bray. The owner is the root trust anchor, never the
threat.

**Scope of the guarantee:** until a dedicated gateway user exists, this
binds only agents whose *sole* access is the gateway API. Anyone who
can write as `yumchen` can replace gateway code, pinned
`allowed_signers`, epoch state, or the audit log. Claw today has direct
filesystem/terminal access and is not bound by this design.

## 2. Rule-set data

- **Format:** `rules/exec-allowlist.v1.json` — JSON only, no comments, no
  env interpolation, no generated timestamps. Fields: `schema_version`
  (`1`), `kind` (`alloy-ts.shell.exec-allowlist`), `epoch` (monotonic
  integer, anti-rollback), `builtins` array, `rules` array. Each rule: `id`, `surface`,
  `name`, and for host executables an absolute `path`. No duplicates by
  `id` or `(surface, name)`.
- **v1 surfaces:** only `host_executable` is accepted. Rules naming
  `package_script`, `node_modules_bin`, or `local_executable` are
  rejected at validation: those approve a name, not what runs — an agent
  can edit `package.json` or `node_modules/.bin` under an approved name.
  Reintroducing a surface requires binding the executed bytes (hash) in
  the rule.
- **Permitted** = a named builtin from the pinned shell package (below),
  or a command matching a rule. Anything else is denied 126 before the
  classifier. The permitted-builtin list is explicit in the rule set
  (`builtins` array of names), not delegated to the package's own
  `is_builtin` — which today also delegates to an external crate
  (fusevm), so the full set is not enumerable from this repo alone.
  Builtins that can launch other commands are not builtins for this
  purpose: `git`/`repo` spawn a process and are treated as host
  executables requiring a rule; any builtin with an exec escape
  (`xargs`-like, `find -exec`-like, `awk system()`-like) is either
  excluded from the list or its spawned command goes through the same
  allowlist check. Slice-1 list is the non-spawning set only, named in the signed rule
  set: `echo pwd ls rm cat grep wc touch mkdir mv true false seq
  dirname basename` (slice 1.5 removed `awk yes cd exit which`: awk's
  internal I/O, yes unbounded output, cd/exit/which session/host probing) (subject to the exec-escape
  check above; `rm`/`mv`/`touch`/`mkdir` are the writing builtins the
  protected-path proof exercises). Redirection (`>`) is not permitted
  in slice 1: argv form only, no shell syntax.
- **Argument/environment policy:** each host rule carries `args` and
  `env` fields in the v1 format now (no schema bump before first use):
  `args`/`env` schema is defined at slice 4; until then the validator
  rejects any non-empty `rules` array, so no host rule can sneak in
  under an undefined schema. When defined, `args` is an exact argv
  template or enumerated subcommand/flag allowlist — never free-form;
  `env` is the exact environment map. An allowlisted binary with
  arbitrary arguments can run other programs (e.g. `git` via
  config/aliases/hooks, `node -e`), so a host rule without `args`/`env`
  is invalid. Policy content is decided before the first host rule
  (slice 4); the fields exist from slice 1.
- **Canonicalisation:** RFC 8785/JCS-style canonical JSON over the parsed
  document; reject duplicate object keys, floats, nulls, unknown fields.
  UTF-8, no BOM. Hash = lowercase hex SHA-256 of canonical bytes.
- **Validation:** exact `schema_version`/`kind`; host paths absolute, no
  `..`; no rule named `alloy-shell-denied-canary`; no wildcard/glob/regex
  entries. Host paths are realpath-resolved at startup and exec spawns
  the resolved realpath, not the original path; the resolved path is
  recorded in receipts (path identity, not binary identity — residual).
- **Canonical copy:** this repo, `rules/exec-allowlist.v1.json`. Approval
  facts live in verify's approval store and deploy beside the rule file
  as a sidecar. `SHELL_PACKAGE_PATH` may locate the package; it cannot
  define policy. Missing package/file/sidecar => refuse exec, no fallback.
- **Trust root:** owner public key pinned in the gateway deployment
  artifact (verify `allowed_signers`), never supplied by caller or agent.

### Verify interface

Reuse approval-signatures v0.3 shape — do not invent a fact format. The
approval payload binds: `approval_id`, `scopes` (must include
`shell-rules`), rule-set hash, `epoch`, `shell_package_digest`
(required — builtins are policy; a swapped package with a valid
approval must refuse on digest mismatch), `iat`, expiry. Gateway checks,
at startup and per exec (cache keyed by rule-file hash is allowed;
expiry and revocation re-checked per exec):

- signature valid against pinned `allowed_signers` (present, non-empty);
- scope covers `shell-rules`; hash and epoch match the loaded rule set;
- not expired (validity 12 months from issue, explicit `not_after`, no
  auto-renew; renewal = owner approval of the exact current hash.
  Revocation + epoch + per-change approval are primary, expiry is a
  backstop; 24 months only if chosen at issuance);
- not revoked: the signed revocation registry carries a monotonic
  sequence number; gateway persists the highest accepted
  `(sequence, registry_hash)` and refuses a lower sequence, or an equal
  sequence with a different hash (replay/swap), exactly as for epochs. Missing/unreadable
  registry = refuse. Present registry with the approval id absent means
  not revoked;
- package digest matches the approval (below) and anti-rollback:
  gateway persists highest accepted
  `(epoch, rule_set_hash, shell_package_digest)`. Accept
  `epoch > highest`; accept `epoch == highest` only with identical
  hash **and** digest; refuse lower epoch, same-epoch-different-hash,
  or same-epoch-different-digest with 503 `rule_set_stale_epoch`.
  Upgrading the package without changing rules therefore requires an
  epoch bump and a new approval — an old package with its old,
  still-valid approval must not replay at the same epoch. A missing
  epoch state file refuses exec unless explicitly bootstrapped by the
  owner (deleting state must not permit replay). Same rule for the
  revocation-sequence state. Under the same user (`yumchen`) these
  state files are convention, not tamper-proof (see §5 residual).

Failure reasons are an enum, each mapping to exactly one HTTP reason in
§3: `malformed`, `bad_signature`, `hash_mismatch`, `scope_mismatch`,
`signer_not_allowed`, `revoked`, `revocation_unavailable`, `expired`,
`verify_unavailable`, `package_digest_mismatch`.
`shell_package_digest` is SHA-256 over the exact bytes actually loaded:
the JS entry the worker imports, the native binary it loads, and any
runtime dependencies resolved from the package directory, hashed as a
sorted manifest of (relative path, file SHA-256). Hashing a version
string or an unloaded artifact does not count.

Gateway never issues approvals; it only verifies them. Approving hash X
cannot approve hash Y; the requesting agent cannot self-approve.

## 3. Change/approval flow and refusals

1. Editor changes the rule file in a git branch, bumping `epoch`;
   canonical hash computed deterministically.
2. Owner approves that exact hash+epoch+package digest through verify; signed fact with
   `approval_id` and validity window.
3. Deployment bundle (Bray LaunchAgent) copies rule file + sidecar.
   Gateway verifies per §2; approval id carried into receipts.
4. "Stale" = expired, hash/epoch mismatch, revoked, replayed registry,
   or verify unavailable. Never a warning.

Order of checks per exec: rule-set/approval validity → allowlist →
classifier/approval for allowlisted risky commands → executor. A
non-allowlisted command is denied before classification, so it can
never pend for approval. Compound syntax (pipelines, `&&`, redirection
to spawn) is rejected in v1: argv form only, one invocation, one
`rule_id`, one exit code. Per-invocation records are future work if
compound commands are ever admitted.

| Failure | Behaviour | Receipt outcome |
|---|---|---|
| Missing/malformed rule file, bad schema, duplicate keys, rejected surface | Exec disabled; HTTP 503, reason `rule_set_invalid`; no child spawned | `refused_config`, `exit_code:null`, `http_status:503` |
| Rule hash/epoch not covered by approval (`hash_mismatch`) | HTTP 503, reason `rule_set_unapproved` | same |
| `malformed` / `bad_signature` / `signer_not_allowed` approval | HTTP 503, reason `approval_invalid` | same |
| `scope_mismatch` | HTTP 503, reason `approval_scope_mismatch` | same |
| `expired` | HTTP 503, reason `approval_expired` | same |
| `revoked` | HTTP 503, reason `approval_revoked` | same |
| Missing/unreadable/replayed revocation registry | HTTP 503, reason `revocation_unavailable` | same |
| `verify_unavailable` | HTTP 503, reason `verify_unavailable` | same |
| Package digest mismatch | HTTP 503, reason `package_digest_mismatch` | same |
| Lower epoch / same-epoch-different-hash / missing epoch state | HTTP 503, reason `rule_set_stale_epoch` | same |
| Command not in valid rule set | No child spawned; denial exit 126, before classifier | `denied_not_permitted`, `exit_code:126` |
| Compound syntax in v1 | No child spawned; denial exit 126 | `denied_not_permitted`, `exit_code:126` |
| Sandbox package absent/load failure | HTTP 501, reason `executor_unavailable`; never host spawn | `refused_executor`, `http_status:501` |
| Startup canary failure | Exec disabled; HTTP 501, reason `startup_canary_failed` | `refused_executor`, `http_status:501` |
| `EXECUTOR=host` set (transition) | Exec disabled; HTTP 501, reason `host_executor_disabled` | `refused_executor`, `http_status:501` |
| Intent-receipt write failure | Refuse to run; HTTP 503, reason `audit_unavailable` | (no receipt — that is the point) |

## 4. Executor selection + startup canary

- **Only executor:** `alloy-ts/shell`. Missing package or load failure =>
  501; missing config never selects host. Allowlisted host executables
  are spawned by shell, at their startup-resolved realpath.
- **Startup canary:** after rule/approval validation, gateway runs
  `alloy-shell-denied-canary` (no args, fixed cwd, principal
  `system:startup-canary`) through the normal exec path — no classifier
  bypass needed, since allowlist denial precedes classification.
  Expected: exit 126 **and** `outcome=denied_not_permitted`, receipt
  `executor_kind=alloy-ts/shell`, receipt `rule_set_hash` equals loaded
  hash. Anything else => `exec_disabled`, HTTP 501
  `startup_canary_failed`. Process may stay up for health.
- **Builtin writes:** builtins confine to cwd root, but the root must
  not contain the gateway, shell package, rule sidecar, trust anchors,
  epoch/revocation state, or audit log — or those paths are
  write-denied explicitly. The exclusion check runs on the resolved
  (realpath) target, so symlinks cannot bypass it, and renaming or
  deleting any parent directory of a protected path is denied. On Bray
  the cwd root `~/Workspaces` contains the shell clone, so this
  exclusion is load-bearing, not theoretical.
- **Legacy env allowlist:** `SHELL_ALLOW_HOST_EXECUTABLES` ignored and
  logged loudly in the transition slice; auto-default disk probing
  deleted. Next slice deletes the env name.
- **`EXECUTOR=host`:** transition slice hard-refuses
  (`host_executor_disabled`, exec 501); following slice deletes the
  host-spawn branch. Setting it can never enable host spawn.
- **Residual:** canary proves deny path + executor kind, not that an
  allowlisted command works. Positive smoke only with an explicit
  harmless rule, recorded as host-access residual.

## 5. Receipts/audit

- **Two records per exec:** an intent record written and fsynced before
  execution, an outcome record after. If the intent write fails, the
  command does not run (503 `audit_unavailable`). Writers are
  serialised (single writer / lock) so the hash chain cannot fork.
- **Fields:** `receipt_version`, `receipt_id`, `phase`
  (`intent`/`outcome`), `ts`, `request_id`, `principal_id`,
  `command_hash` (SHA-256 of canonical argv/cwd tuple; no raw command
  text), `cwd`, `executor_kind`, `shell_package_digest` (required in the approval, §2; recorded here
  per exec), `rule_set_hash`, `rule_set_epoch`,
  `rule_set_approval_id`, `cwd_root_hash`, `exec_policy_config_hash`,
  `rule_id`/null, `command_approval_id`/null, `decision`
  (`allow`/`deny`), `outcome` (`ran` | `denied_not_permitted` |
  `refused_config` | `refused_executor`), `exit_code`/null,
  `http_status`, `duration_ms`, `prev_receipt_hash`, `receipt_hash`.
- **Nullability by phase:** intent records have `outcome`,
  `exit_code`, `duration_ms`, `http_status` null; outcome records fill
  them. When the rule file itself is malformed, `rule_set_hash`/
  `rule_set_epoch`/`rule_set_approval_id` are null and
  `rule_set_raw_sha256` records the raw file hash (null otherwise).
  `rule_id`/`command_approval_id` null when not applicable.
- **Lost outcomes:** if the command ran but the outcome write fails, or
  the gateway crashes between intent and outcome, the intent is an
  orphan: `audit verify` reports it as "result unknown", never as
  success or denial. After any receipt-write failure, further exec
  stops (503 `audit_unavailable`) until the owner inspects; the stop
  is a persisted flag, so a LaunchAgent restart cannot clear it. At
  startup the gateway also refuses exec on an orphan intent or a
  half-written last line, until owner inspection clears the flag.
- **Storage:** append-only JSONL under
  `~/.alloy/gateway/audit/exec-receipts.jsonl`. Denials same file/fields
  as runs; the `curl --version` denial must be inspectable.
- **Same-user residual:** gateway runs as the owner's user, same as
  agents on Bray — file permissions make the log, sidecar, and state
  files conventions, not enforcement, until a dedicated gateway user
  exists. See §1 scope of the guarantee.
- **Tamper evidence:** hash-chained receipts; verify may anchor/sign the
  head hash on a schedule (slice 3). Without an anchored head, a
  privileged local rewrite is undetectable — named absence, no WORM
  claim.

## 6. Slices

Proofs are deterministic checks added with each slice. Rollback target is
always a fail-closed build; never roll back to one serving host spawn —
if none exists, disable the exec route.

**Slice 0 — Trust prerequisites.** Owner approval key pinned in verify
`allowed_signers`; signed revocation registry (sequence 0) exists;
epoch/revocation state explicitly bootstrapped. Without this, slice 1
deploying just disables exec — that may be acceptable, but it is a
choice, not a surprise.

**Slice 1 — Sandbox-only + empty rule set (`epoch: 1`, minimum valid epoch) + approval
verification + epoch/revocation state + allowlist-before-classifier +
canary + intent/outcome receipts.** Approval checking is in this slice,
not deferred: an unchecked signature is theatre. Proof: gate probe
`curl --version` child exit `126` (not `pending_approval`); receipt
shows `executor_kind=alloy-ts/shell`, `rule_set_hash=H0`,
`outcome=denied_not_permitted`; startup prints
`canary_exit=126 state=exec_enabled`; tampered rule file refuses 503
`rule_set_unapproved`; unsigned fact 503 `approval_invalid`; expired
fact 503 `approval_expired`; replayed older epoch 503
`rule_set_stale_epoch`; deleted epoch state refuses; missing revocation
registry 503 `revocation_unavailable`; replayed older registry refuses;
compound command denied 126; builtin write into gateway/package path
denied; intent-write failure (audit path unwritable) refuses to run; and a
positive proof: permitted builtin `pwd` runs, exit 0, intent+outcome
receipts written — a gateway that denies everything must not pass.

**Slice 2 — Delete legacy allowlist + host executor.** Proof:
`SHELL_ALLOW_HOST_EXECUTABLES='{"curl":"/usr/bin/curl"}'` still yields
126/H0; `EXECUTOR=host` yields `host_executor_disabled`/501; grep of
source (excluding tests, whose proof sets the env var) for
`defaultAllowHostExecutables`, `SHELL_ALLOW_HOST_EXECUTABLES`, host
executor branch returns no hits.

**Slice 3 — Audit verification + head anchoring.** `audit verify` exits
0 on unmodified log, nonzero `chain_mismatch` on a byte-flipped copy;
denial query shows the `curl --version` denial; verify anchors head.
Rollback: slice-2 bundle; receipts remain, chain verification absent.

**Slice 4 — First allowlisted executable proof.** Argument/environment
policy for the rule defined first (§2). Add one harmless allowlisted
executable via a new signed approval at `epoch + 1`; gate exec returns
its expected exit and the receipt binds the new rule-set hash +
approval id. Rollback is not a bundle rollback: issue an owner-signed
rule set with that executable removed at a higher epoch (or revoke the
approval), so anti-rollback still holds.

## 7. Residuals and owner decisions

1. Allowlisted host executable = full host access within its
   argument/environment policy (allowlisting `node` negates the
   sandbox). Keep empty/minimal until alloy-ts/container isolation;
   each addition is an owner approval.
2. Denied canary is not positive-execution proof; accepted for slice 1.
3. Audit tamper evidence local unless head anchored (slice 3).
4. Approval expiry 12 months from issue, explicit `not_after`, no
   auto-renew, fail-closed; renewal = owner approval of the exact
   current hash. Expiry is a backstop; revocation + epoch + per-change
   approval are primary.
5. Host mode hard-fails slice 1, deleted slice 2; no owner-signed host
   mode unless a concrete migration need appears.
6. Shell repo owns rule-set bytes; verify owns approval facts; gateway
   pins trust root in deployment artifact, not env.
7. `risk.ts` shrinks to approval binding for allowlisted risky commands
   only; allowlist denial precedes it and it never substitutes for it.
8. Same-user residual (§1, §5) until dedicated gateway user: guarantee
   binds only gateway-API-only agents.
9. Slice 0 prerequisites (key pinning, revocation registry, state
   bootstrap) gate slice 1 serving exec at all.
