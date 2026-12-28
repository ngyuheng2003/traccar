# Rejected form logins

The null-result branch of `SessionResource.add` calls `LogAction.failedLogin` with
`LoginContext.FORM`. It still returns HTTP 401. Each rejection makes one attempt to store
a `denied` action with the existing timestamp and address fields and these attributes.

| Attribute | Value |
| --- | --- |
| eventCategory | authentication |
| authMethod | form |
| outcome | login_rejected |

A null result can have several causes, including forced OpenID. The event makes no
claim about the password. It contains no form fields, account identifier, token or
exception message. A TOTP challenge, a successful login and exceptions that bypass
this branch do not advance the counter. The one-argument method remains available
for other callers and does not classify them as form rejections.

## Window and limits

* An injected singleton tracks fixed windows per normalized IP address using a
  monotonic clock. The first rejection starts the window. The fifth rejection within
  60 seconds emits one WARN. Further rejections in that window still produce audits.
  At exactly 60 seconds a rejection starts a fresh window. Success does not reset it.
* Address selection still uses `WebHelper`. Only IP literals of at most 48 characters
  are accepted, without zone identifiers. Invalid or missing addresses yield an
  anonymous audit and no counter. Forwarded headers are only as trustworthy as
  the proxy configuration. Users behind a shared address may be counted together.
* Each update expires old windows from the head of an insertion-ordered map.
  At 10,000 live entries, a new address evicts the oldest window, even if recently
  updated. Time is read inside the same lock as the update. Storage and logging
  happen outside the lock.
* Detection is best effort. Eviction and restarts lose counts. Each process has
  separate state. Failures spanning two windows can fall below the threshold in both.
  This feature does not lock accounts, limit requests or send external notifications.

## Verification

Run from the repository root with JDK 21 in PowerShell.

```powershell
.\gradlew.bat test --tests "org.traccar.helper.LoginFailureMonitorTest" --tests "org.traccar.helper.LogActionTest" --tests "org.traccar.api.resource.SessionResourceTest"
```

The tests cover the threshold, expiry, capacity, concurrent requests, a single
warning for six denials, H2 persistence, legacy callers, the 401 response,
the TOTP challenge and successful login. The HTML report is in
`build/reports/tests/test/index.html`.
