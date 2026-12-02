# Changelog

## v0.4.0 (2026-12-02)

**Breaking: on macaw_auth 0.6.0 from Hex, whose contract it implements in full, with a password change that keeps the caller's session, `must_change_password` mapped at last, errors as values, and, for now, no sign-in throttle (#39).** Read each **Breaking** entry below.

- **Breaking: on macaw_auth `~> 0.6.0`, whose contract this backend now implements in full** (#38, #13, #3). The kit runs its thirty tests: twenty pass, and the nine second-factor tests and the throttle test are pending, each saying why.
  - **Breaking, security: sign-in failures are no longer throttled.** macaw_auth 0.6 keeps its native throttle's counts in the native backend's own table, read through its repo, which an Ash host has none of. Under 0.6 every sign-in through this backend raised there, so `authenticate/2` no longer calls it, and never answers `:throttled`. This backend's own throttle is #39. Until then, **a host that needs sign-in throttling limits its sign-in route's request rate** (`Macaw.Plug.RateLimit`, macaw_host). This was the owner's decision, to release on macaw_auth's current contract rather than wait.
  - **`change_password/3`**, a user's own change. **No session alone changes a password:**
    - The proof is `current:`, the current password checked by the password strategy's hash provider, or `:owed` for a user who owes the change.
    - It refuses `:no_password`, `:password_nul`, `:password_too_long` (past what the provider reads: 72 bytes for bcrypt), `:not_found`, `:not_local` and `:invalid_credentials`, each changing nothing.
    - The hash is written through the user resource's own update action. Every other session is revoked and announced, and the caller's is kept.
    - **The caller's session is kept under `apply_on_password_change?` too.** The write's actor, `%Macaw.Auth.Ash.PasswordChange{}`, names it, and `Macaw.Auth.Ash.SpareSession`, now on the token resource's `revoke_all_stored_for_subject`, spares it.
  - **Two configuration keys.**
    - **`password_change_action`** is the update action a password change writes through, by default the primary update action. **Breaking: a host signing in by password whose user resource has no primary update action refuses to boot until it names one.**
    - **`must_change_password_field`** (optional) maps the contract's `must_change_password`, so a user can owe a password change at last, and a change clears it.
  - `enrollment_ticket/2`, `enrollment/2` and `enroll_second_factor/3` answer `{:error, :unsupported}`, as the second factor does.
  - A session's `expires_at` is its token's expiry, so the remember cookie dies with the JWT.
  - The conformance fixtures gain `break_config!/0`, and `user!/1` honors `must_change_password`.
  - Tests follow macaw_auth 0.6: the Plug session holds the session id, not the token, and `Macaw.Auth.complete_step/3` takes only `:password_change`.
- **Properties prove the readers of untrusted input answer values** (#34, #12, spec/00 §5). Over generated malformed input, run over 40 seeds, three readers answer a value and never raise: `Macaw.Auth.Ash.Config.parse/1` over any settings, `Macaw.Auth.Ash.Strategy.Ldap.source/1` over any source, and a sign-in over any credentials and address, through `Macaw.Auth.Ash.authenticate/2` and `Macaw.Auth.Ash.Strategy.Ldap.sign_in/4`. The properties found two raises, both now values. Credentials that aren't a map, a struct among them, are refused as `:invalid_credentials`, as empty ones are. A source map with a key that is neither an atom nor a string, at any depth, is a fault of `source/1`. macaw_auth's own parser raised on such a key (dco-tek/macaw/macaw_auth#111).
- **The rule is in the spec** (#33, #12). spec/00 §5 says a failure is answered as a value, and a raise is allowed only in a `!` twin of a function with the same name. Nothing raises on input a viewer, a host's settings or a directory controls, and a host's own callback may raise uncaught. `ci/raises.exs` is the guard. Spec 01 §1 and 05 §1 link the rule where they name the twins.
- **CI: a raise outside the `!` twins fails the pipeline** (#32, #12). `ci/raises.exs`, the family's copy, finds every `raise`, `throw` and `exit` in `lib/`. The new `raises` job fails on any raise outside `ci/raises_allowlist.exs`, and on a stale entry. The allowlist holds three entries, all `:bang`: `Macaw.Auth.Ash.Config.get!/0`, `Macaw.Auth.Ash.Config.parse!/1` and `Macaw.Auth.Ash.Strategy.Ldap.source!/1`.
- **Breaking: errors are values** (#31, #12). A failure is answered, not raised, and a raise is only a `!` twin's:
  - **`Macaw.Auth.Ash.Config.get/0` and `Macaw.Auth.Ash.Config.parse/1` answer `{:ok, config}` or `{:error, message}`.** The message is the one they raised before, `"config :macaw_auth, Macaw.Auth.Ash: <fault>"`. **The `!` twins are `Macaw.Auth.Ash.Config.get!/0` (new) and `Macaw.Auth.Ash.Config.parse!/1`,** which raise that `ArgumentError`. **A host that called `get/0` for the struct calls `get!/0`.** `parse!/1` is unchanged.
  - Settings that aren't a keyword list, and a user resource that isn't AshAuthentication's, are faults now, not crashes. So is a `domain` that isn't an Ash domain, `"domain: <v> is not an Ash domain"`, which used to raise inside Ash at the first sign-in.
  - **`Macaw.Auth.Ash.Strategy.Ldap.source/1` (new) answers `{:ok, source}` or `{:error, message}`; `Macaw.Auth.Ash.Strategy.Ldap.source!/1` is its twin.** A source function's result that is neither a map nor a keyword list is a fault too.
  - **`Macaw.Auth.Ash.Strategy.Ldap.sign_in/4` never raises.** A faulty source configuration used to raise `ArgumentError` at sign-in; it is now `{:error, :misconfigured, false}`, logged, so the chain passes on to the next strategy. The user resource refusing a provisioned row used to re-raise Ash's error; it is now `{:error, :provision_failed, true}`, logged. That covers the create, the refresh, the read by identity, and a source or disabled field the record lacks, which used to raise `KeyError`. `explain_refusal/1` words both.
  - `authenticate/2` takes a `:remote_ip` that isn't an address (a malformed tuple, any other term) as no address, never a crash.
  - `Macaw.Auth.Ash.check_config!/0` and the library's own readers go through `get!/0`; boot still refuses a misconfigured host with the same `ArgumentError`.
- **CI: the family's scripts are current, and every branch pipeline self-tests the stress runner** (#35, dco-tek/macaw/macaw#313, dco-tek/macaw/macaw_data#420). `ci/rules.exs` and `ci/stress.exs` are re-vendored from the family reference: rules now refuses a module defined after a test file's test module, and stress tells a run's pid from `/proc/PID`, else `ps`, else reports that it can't, never crashing. The `stress-self-test` job runs `elixir ci/stress.exs --self-test` on the stress job's image in every branch pipeline.
- **Security, dependencies:** the lock takes ash 3.38.0, phoenix 1.8.17, phoenix_live_view 1.2.15 and plug 1.20.4, for EEF-CVE-2026-124283 (ash), EEF-CVE-2026-128361 and EEF-CVE-2026-129344 (phoenix), EEF-CVE-2026-126334 (phoenix_live_view) and EEF-CVE-2026-120287 (plug); mix.exs's requirements are unchanged (#30, #29).
- The Hex docs build without warnings, and a `docs` CI job (`mix docs --warnings-as-errors`) holds them to it. `Strategy.Ldap.sign_in/4` is specced with `Ash.Resource.Record.t()`, because Ash defines `Ash.Resource.record()` only before OTP 29. The docs of `authenticate/2` and `sign_in/4` link the callback `c:Macaw.Auth.Native.Source.knows?/2`, not the LDAP source's hidden implementation (#23, #24).
- Only sessions are announced. A revoked token that was never a Macaw session (a password-reset token, the sign-in token a reset or a password sign-in signs) is no longer sent to the user's open pages as `{:sessions_revoked, [jti]}`. Log-out-everywhere with a reset pending, a password reset, and the reset token being used up each told pages one of these before. **`Macaw.Auth.Ash.Notifier.announce/2` now announces only rows that carry Macaw's metadata in `extra_data`** (`Macaw.Auth.Ash.Sessions.session?/1`, new), so a host calling it with bare `%{jti, subject}` rows is told nothing. spec/06 records that a reset's own sign-in token is revoked at once under `apply_on_password_change?` (#21, #22).
- Tests: a password change and a password reset under `apply_on_password_change?` revoke the user's sessions and tell their open pages (spec/04 §2). Both fail on ash_authentication 4.15.0. The test user now has the installer's `change_password` and `reset_password_with_token` actions, with the option on (#19, #20).
- ash_authentication `~> 4.15 and >= 4.15.1`, so no host resolves 4.15.0. EEF-CVE-2026-110826: with `apply_on_password_change?`, a non-atomic password change or reset left the user's stored tokens unrevoked, and the revocation announcement (spec/04 §2) never went out. The lock takes ecto 3.14.3 (EEF-CVE-2026-118391) and ash_sql 0.8.8 (0.8.4 is retired) (#16).
- surfex `~> 0.11.0` (dev and test only): `mix surfex.status` reports what it did under 0.10.0, its triangle gaps now grouped by spec file; `.surfex.exs` passes 0.11's key validation unchanged (#11).
- `mix hex.audit` runs in CI, so a locked package with a security advisory fails the pipeline. phoenix_html is locked at 4.4.0 (EEF-CVE-2026-117645). assent 0.2.13 (EEF-CVE-2026-117656, Sign in with Apple) stays, because ash_authentication 4.x requires `< 0.3.0`; it is acknowledged by its id in `ci/advisories_allowlist.exs` (the family's `ci/advisories.exs` guard, which fails on a stale entry, #9), and the README and spec/00 §2 say an Apple strategy is unsafe until ash_authentication allows assent 0.3.2 (#8, macaw#214).

## v0.3.4 (2026-10-30)

- A user's session subject is AshAuthentication's own (`AshAuthentication.user_to_subject/1` on a record carrying only the id), never a second hand-built spelling, so listing and revoking a deleted user's sessions keep finding them (#4, macaw#188 A2).

## v0.3.3 (2026-10-28)

- Tests check that a refusal spends a hash by the verifications that run, never by timing two runs, and a test forbids timing in `test/` (#1).

## v0.3.2 (2026-10-28)

- The macaw logo in the docs and the README (macaw#175).
- CI: the LDAP fixture image moved with the server, now Collpa: `dco-tek/macaw/collpa/ci-ldap` (collpa#146).

## v0.3.1 (2026-10-28)

- On Hex: depends on `macaw_auth ~> 0.4.1` from Hex instead of its git tag; the README installs from Hex (macaw#155).
- The README opens with the early-release notice (macaw#174).
- Package metadata for Hex: the public home, the changelog link, the files shipped, and docs with `ex_doc` (macaw_compose#155).

## v0.3.0 (2026-10-27)

- check_config!/0 at boot; onto macaw_auth v0.4.0; v0.3.0

## v0.2.1 (2026-10-27)

- misconfigurations refused at Config load; v0.2.1

## v0.2.0 (2026-10-27)

- onto macaw_auth v0.2.0; v0.2.0

## v0.1.1 (2026-10-27)

- throttle, token-lifetime and idle_days checks, deleted-user refusal

## v0.1.0 (2026-10-27)

- macaw_auth_ash 0.1.0: macaw_auth over AshAuthentication 4.15, and the LDAP strategy
