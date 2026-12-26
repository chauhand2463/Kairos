# ADR 023: The Operator's Own Login Is the One Form a Passive Scan Sends

- Status: Accepted
- Date: 2026-12-26
- Deciders: Architecture owner

## Context

A login is a `POST`, and the policy refuses every `POST` that is not a permitted
state-changing action. So no declared login was ever sent, in any scan profile. All checks
that compare users found nothing, and the assessment still ended as `COMPLETED`.

Once logins were allowed, a test through all real layers showed more faults that this had
hidden: storing the evidence of a login broke a database key, users did not log in after
domain mapping, two assessments with the same profile name shared evidence ids, a session
cookie was sent without its name, and words of the login answer were scanned as pages.

## Decision

1. **Recording a login is the permission to send it.** The policy lets a request pass the
   risk limit and the method rule only if it equals the stored profile: assessment, profile,
   origin, path with query, method, and exactly the two credential references. Everything
   else is an ordinary form and stays refused.
2. **The proxy does not take the worker's word.** It asks the control plane for the profile
   (`GET /proxy/assessments/{id}/auth-profiles/{profile_id}`, references only). Without a
   clear answer the request is refused.
3. **All other rules still apply:** authorization and expiry, origin, excluded paths,
   addresses, permitted profiles, budget. The audit log names the login
   (`DECLARED_LOGIN`). The policy version is `policy-1.2.0`.
4. **A login outside the scope is refused when it is recorded,** before its password is
   stored, instead of failing later during the scan.
5. **Secrets are hidden by value.** A site may call its password field `pwd` or return the
   session under any name, so rules about names are not enough. The worker replaces the
   values it sent and received. The proxy keeps no body of a login answer and masks both
   login fields.
6. **Each login is a task.** A login that fails leaves a `FAILED` or `BLOCKED` task, and the
   assessment ends as `COMPLETED_WITH_LIMITATIONS` and names the user.
7. **Only addresses in JSON are followed.** Text counts as a page if it starts with `/`,
   `http://` or `https://`.

## Consequences

- A passive scan now changes something small on the target: it opens sessions, and a wrong
  password counts as one failed attempt. Each login is sent once per assessment, unless the
  runner stops before its result is stored.
- Login pages that need a hidden form token (CSRF), a second factor, or another site (SSO)
  are not supported. They end as a failed login.
- Profiles recorded earlier with a cookie and no `session_header_template` must be recorded
  again; new ones get `name={value}`.
- Logins can be declared through the API only. The TUI form has no fields for them yet.

## Alternatives considered

- **Mark logins as `STATE_CHANGING`.** Rejected: it would need the deepest scan profile and
  a permission that also opens every other form.
- **Let the worker flag a request as a login.** Rejected: the worker reads answers of the
  target, so the proxy must not trust it.
