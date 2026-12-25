# Enforceable exec — design

Status: adopted 2026-12-25 by Yum (adopt-with-fixes adjudication of an
external opinion; supersedes the plan-delegate raw-gemini plan of the same
day). Local only; nothing here is implemented or deployed yet.

## 1. Verdict

Make `alloy-ts/shell` the only exec path; host spawn becomes impossible by
config, then deleted. The allowlist is a canonical JSON rule-set in this
repo, SHA-256 hashed, accepted only with an owner approval fact for that
exact hash, issued under alloy-ts/verify's adopted approval-signatures
v0.3. Gateway startup refuses exec unless the sandbox loads, the
rule-set/approval validates, and a denied canary returns exit 126. Every
run and denial writes a receipt binding command hash, executor kind,
rule-set hash, rule-set approval id, deployment-config hash, and
exit/refusal code. First slice ships an empty host allowlist (builtins
only — remote `git`/`container` stop until individually approved),
approval verification wired from the start, sandbox-only selection,
startup canary, and proves `curl --version` through the gate returns 126.

Boundary split: shell owns the enforcement mechanism; verify owns
policy/audit authority (approval facts, revocation); infra/claw + gate
owns deployment onto Bray. The owner is the root trust anchor, never the
threat; untrusted agents holding scoped grants are what this binds.

## 2. Rule-set data

- **Format:** `rules/exec-allowlist.v1.json` — JSON only, no comments, no
  env interpolation, no generated timestamps. Fields: `schema_version`
  (`1`), `kind` (`alloy-ts.shell.exec-allowlist`), `epoch` (monotonic
  integer, anti-rollback), `rules` array. Each rule: `id`, `surface`
  (`host_executable` | `local_executable` | `package_script` |
  `node_modules_bin`), `name`, and for host executables an absolute
  `path`. No duplicates by `id` or `(surface, name)`.
- **Canonicalisation:** RFC 8785/JCS-style canonical JSON over the parsed
  document; reject duplicate object keys, floats, nulls, unknown fields.
  UTF-8, no BOM. Hash = lowercase hex SHA-256 of canonical bytes.
- **Validation:** exact `schema_version`/`kind`; host paths absolute, no
  `..`; no rule named `alloy-shell-denied-canary`; no wildcard/glob/regex
  entries. Host paths are realpath-resolved at startup and the resolved
  path recorded in receipts (path identity, not binary identity — named
  residual).
- **Canonical copy:** this repo, `rules/exec-allowlist.v1.json`. Approval
  facts live in verify's approval store and deploy beside the rule file
  as a sidecar. `SHELL_PACKAGE_PATH` may locate the package; it cannot
  define policy. Missing package/file/sidecar => refuse exec, no fallback.
- **Trust root:** owner public key pinned in the gateway deployment
  artifact (verify `allowed_signers`), never supplied by caller or agent.

### Verify interface

Reuse approval-signatures v0.3 shape — do not invent a fact format. The
approval payload binds: `approval_id`, `scopes` (must include
`shell-rules`), rule-set hash, `epoch`, `iat`, expiry. Gateway checks,
at startup and per exec (cache keyed by rule-file hash is allowed;
expiry and revocation re-checked per exec):

- signature valid against pinned `allowed_signers`;
- scope covers `shell-rules`; hash and epoch match the loaded rule set;
- not expired (validity 12 months from issue, explicit `not_after`, no
  auto-renew; renewal = owner approval of the exact current hash.
  Revocation + epoch + per-change approval are primary, expiry is a
  backstop; 24 months only if chosen at issuance);
- not in the signed revocation registry (missing registry = blocked,
  per v0.3);
- anti-rollback: gateway persists highest accepted
  `(epoch, rule_set_hash)`. Accept `epoch > highest`; accept
  `epoch == highest` only with identical hash; refuse lower epoch or
  same-epoch-different-hash with 503 `rule_set_stale_epoch`. Under the
  same user (`yumchen`) the state file is convention, not tamper-proof
  (see §5 residual).

Failure reasons are an enum: `malformed`, `bad_signature`,
`hash_mismatch`, `scope_mismatch`, `signer_not_allowed`, `revoked`,
`revocation_unavailable`, `expired`, `verify_unavailable`.
`allowed_signers` must be present and non-empty; a present revocation
registry with the approval id absent means not revoked.

Gateway never issues approvals; it only verifies them. Approving hash X
cannot approve hash Y; the requesting agent cannot self-approve.

## 3. Change/approval flow and refusals

1. Editor changes the rule file in a git branch, bumping `epoch`;
   canonical hash computed deterministically.
2. Owner approves that exact hash+epoch through verify; signed fact with
   `approval_id` and validity window.
3. Deployment bundle (Bray LaunchAgent) copies rule file + sidecar.
   Gateway verifies per §2; approval id carried into receipts.
4. "Stale" = expired, hash/epoch mismatch, revoked, or verify
   unavailable. Never a warning.

| Failure | Behaviour | Receipt outcome |
|---|---|---|
| Missing/malformed rule file, bad schema, duplicate keys | Exec disabled; HTTP 503 `exec_unavailable`, reason `rule_set_invalid`; no child spawned | `refused_config`, `exit_code:null`, `http_status:503` |
| Rule hash/epoch not covered by approval | HTTP 503, reason `rule_set_unapproved` | same |
| Malformed/unsigned/non-owner approval, missing revocation registry | HTTP 503, reason `approval_invalid` | same |
| Expired approval | HTTP 503, reason `approval_expired` | same |
| Revoked approval | HTTP 503, reason `approval_revoked` | same |
| Lower epoch / same-epoch-different-hash | HTTP 503, reason `rule_set_stale_epoch` | same |
| Missing/unreadable revocation registry | HTTP 503, reason `revocation_unavailable` | same |
| Command not in valid rule set | No child spawned; denial exit 126 | `denied_not_permitted`, `exit_code:126` |
| Sandbox package absent/load failure | HTTP 501 `executor_unavailable`; never host spawn | `refused_executor`, `http_status:501` |

## 4. Executor selection + startup canary

- **Only executor:** `alloy-ts/shell`. Missing package or load failure =>
  501; missing config never selects host.
- **Startup canary:** after rule/approval validation, gateway invokes the
  executor directly (bypassing the risk classifier, which would route an
  unknown command to approval-pending; principal = `system:startup-canary`) with command
  `alloy-shell-denied-canary`, no args, fixed cwd. Expected: exit 126,
  receipt `executor_kind=alloy-ts/shell`, receipt `rule_set_hash` equals
  loaded hash. Anything else => `exec_disabled`; every exec returns HTTP
  501 `startup_canary_failed`. Process may stay up for health.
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

- **Fields:** `receipt_version`, `receipt_id`, `ts`, `request_id`,
  `principal_id`, `command_hash` (SHA-256 of canonical argv/cwd tuple; no
  raw command text — redaction is undefined, hash suffices), `cwd`,
  `executor_kind`, `rule_set_hash`, `rule_set_epoch`,
  `rule_set_approval_id`, `cwd_root_hash`, `exec_policy_config_hash`
  (deployment config still outside the rule set), `rule_id`/null, `command_approval_id`/null,
  `decision` (`allow`/`deny`), `outcome` (`ran` |
  `denied_not_permitted` | `refused_config` | `refused_executor`),
  `exit_code`/null, `http_status`, `duration_ms`, `prev_receipt_hash`,
  `receipt_hash`.
- **Storage:** append-only JSONL under
  `~/.alloy/gateway/audit/exec-receipts.jsonl`. Denials same file/fields
  as runs; the `curl --version` denial must be inspectable.
- **Same-user residual:** gateway runs as the owner's user, same as
  agents on Bray — file permissions make the log and rule sidecar
  conventions, not enforcement, until a dedicated gateway user exists.
- **Tamper evidence:** hash-chained receipts; verify may anchor/sign the
  head hash on a schedule. Without an anchored head, a privileged local
  rewrite is undetectable — named absence, no WORM claim.

## 6. Slices

Proofs are deterministic checks added with each slice. Rollback target is
always a fail-closed build; never roll back to one serving host spawn —
if none exists, disable the exec route.

**Slice 1 — Sandbox-only + empty rule set (`epoch: 0`) + approval
verification + epoch state + canary + receipts.** Approval checking is
in this slice, not deferred: an unchecked signature is theatre. Proof:
gate probe `curl --version` child exit `126`; receipt shows
`executor_kind=alloy-ts/shell`, `rule_set_hash=H0`,
`outcome=denied_not_permitted`; startup prints
`canary_exit=126 state=exec_enabled`; tampered rule file (one byte, no
new fact) refuses 503 `rule_set_unapproved`; unsigned fact 503
`approval_invalid`; expired fact 503 `approval_expired`; replaying an
older epoch with its valid old approval refuses 503
`rule_set_stale_epoch`; missing revocation registry refuses 503
`revocation_unavailable`.

**Slice 2 — Delete legacy allowlist + host executor.** Proof:
`SHELL_ALLOW_HOST_EXECUTABLES='{"curl":"/usr/bin/curl"}'` still yields
126/H0; `EXECUTOR=host` yields refusal; grep for
`defaultAllowHostExecutables`, `SHELL_ALLOW_HOST_EXECUTABLES`, host
executor branch returns no hits.

**Slice 3 — Audit verification + head anchoring.** `audit verify` exits
0 on unmodified log, nonzero `chain_mismatch` on a byte-flipped copy;
denial query shows the `curl --version` denial; verify anchors head.
Rollback: slice-2 bundle; receipts remain, chain verification absent.

**Slice 4 — First allowlisted executable proof.** Add one harmless
allowlisted executable via a new signed approval at `epoch + 1`; gate
exec returns its expected exit and the receipt binds the new rule-set
hash + approval id. Rollback is not a bundle rollback: issue an
owner-signed rule set with that executable removed at a higher epoch
(or revoke the approval), so anti-rollback still holds.

## 7. Residuals and owner decisions

1. Allowlisted host executable = full host access (allowlisting `node`
   negates the sandbox). Keep empty/minimal until alloy-ts/container
   isolation; each addition is an owner approval.
2. Denied canary is not positive-execution proof; accepted for slice 1.
3. Audit tamper evidence local unless head anchored (slice 4).
4. Approval expiry 12 months from issue, explicit `not_after`, no
   auto-renew, fail-closed; renewal = owner approval of the exact
   current hash. Expiry is a backstop; revocation + epoch + per-change
   approval are primary.
5. Host mode hard-fails slice 1, deleted slice 2; no owner-signed host
   mode unless a concrete migration need appears.
6. Shell repo owns rule-set bytes; verify owns approval facts; gateway
   pins trust root in deployment artifact, not env.
7. `risk.ts` shrinks to approval binding for allowlisted risky commands
   only; never a substitute for allowlist denial.
8. Same-user residual (§5) until dedicated gateway user.
9. First real approval still needs the owner approval key pinned in
   verify `allowed_signers` + signed revocation registry — shared
   blocker with verify's first approval generally.
