# CR: HTTP Security Headers Filter (add configurable browser security headers to every Traccar web response)

## Part A: Impact Analysis in the Maintenance Process

### A1. Describe and classify the CR

**CR Title:**
Add Configurable HTTP Security Headers (CSP, X-Frame-Options, HSTS, nosniff, Referrer-Policy) to All Traccar Web Responses

**Issue Link:** [#8](https://github.com/ngyuheng2003/traccar/issues/8)

**Description:**
Currently, Traccar's embedded Jetty web server sends no browser security headers; the only exception is `/api/media`, which sends `Content-Security-Policy: sandbox`. This change request adds one servlet filter so that every HTTP response carries `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy: strict-origin-when-cross-origin`, `Content-Security-Policy: frame-ancestors 'self'` and, over HTTPS only, `Strict-Transport-Security`, each of which an administrator can change or switch off in `traccar.xml`.

**Classification: Preventive maintenance (ISO/IEC 14764)**
The missing headers are latent faults: nothing has failed yet, but they leave the web UI open to clickjacking, MIME-sniffing and SSL-stripping attacks. The CR removes these weaknesses before they cause an operational failure, which is preventive maintenance. It is not corrective because no failure has been reported, not adaptive because the environment has not changed, and not perfective because users get no new function.

---

### A2. Position impact analysis in the maintenance process

In the **ISO/IEC 14764** maintenance process, impact analysis takes place in the **Problem and Modification Analysis** activity (in IEEE 1219, the **Analysis** phase).

**Input:**
- the modification request: this CR and its GitHub issue
- the current system: source code at `c007359`, configuration (`Keys.java`, `debug.xml`, `setup/traccar.xml`) and the `traccar-web` UI
- the change history: 10,298 commits

**Decision it supports:** whether to approve the CR, and in what form. For this CR the analysis showed three things:
- one filter registered in `WebServer` reaches every response path, so about 19 components must be retested,
- a strict CSP or `X-Frame-Options: DENY` would break the web UI and the H2 database console,
- the server cannot tell whether a request came over HTTPS when it sits behind a proxy.

So the decision is to **approve the CR with medium risk**, in this form:
- `SAMEORIGIN` instead of `DENY`,
- a cautious default CSP (`frame-ancestors 'self'`),
- HSTS only on HTTPS requests,
- a configuration key for every header.

---

### A3. Impact sets

| Set | Definition (in my own words) | What it contains for this CR |
|---|---|---|
| **SIS** (Starting Impact Set) | The first list of parts I expect to edit directly, made before I trace any dependencies. | `WebServer` (registers the filter), `Keys` (5 new config keys), the new `SecurityHeadersFilter` and its new unit test. |
| **CIS** (Candidate Impact Set) | The SIS plus every part that the dependency analysis says *might* be affected, so it must be changed or at least retested. | The SIS plus 19 components whose responses pass through the new filter or that write the same headers, such as `MediaFilter`, `ConsoleServlet`, `OverrideTextFilter`, `AsyncSocketServlet`, the REST API, the web UI pages and the config files (full list in B3). |
| **AIS** (Actual Impact Set) | The parts that really have to change when the CR is implemented and tested. It is only known after implementation. | Expected: the 4 SIS items. `WebServer` may also need a path exception for `/console` if the H2 console needs a looser policy. |
| **FPIS** (False Positive Impact Set) | Parts in the CIS that turn out not to be affected. | Expected: `CorsResponseFilter`, `McpAuthFilter`, `WellKnownServlet`, and the co-change-only hits (`build.gradle`, `Notificator*`). |
| **DIS** (Discovered Impact Set) | Parts that are affected but that the analysis missed; they show up later during implementation or testing. | Likely candidates: the H2 console pages inside the H2 library jar, the administrator's `customHead` HTML stored in the database, and other websites that embed Traccar in an `<iframe>`. |

---

### A4. Traceability versus dependency analysis

- **Traceability analysis** follows links *between different kinds of artefacts*, such as requirement, design,  code, test. For example, it would go from a requirement "protect the UI against clickjacking" to the code and tests that implement it.
- **Dependency analysis** follows links *inside one kind of artefact*, mostly the source code: calls, data use, inheritance, configuration and files that change together. It shows how a change ripples from one part to the next.

**For this CR I rely mainly on dependency analysis.** Traccar has almost nothing to trace through:
- no requirements specification, design document or traceability matrix;
- its documentation is the README, Javadoc in `Keys.java`, the external website, and `openapi.yaml`, which describes only the JSON API and mentions no response headers (Tool 2 found no security-header names in it);
- there are no tests for the web layer (`src/test/java/org/traccar` has no `web` or `api` test folder).

---

## Part B: Performing the Impact Analysis

### B1. Starting Impact Set (SIS)

| # | Component (to change directly) | File path | How I found it |
|---|---|---|---|
| S1 | `WebServer(Injector, Config)` constructor: register the new filter **before** `GuiceFilter` (line 88), so it is the outermost filter and covers the web UI, `/api`, `/console`, `/api/media` and error pages | `src/main/java/org/traccar/web/WebServer.java:75-111` | Keyword search `git grep addFilter`: every servlet filter in the server is registered in this class (lines 88, 120, 155, 163, 179). I also traced from the browser: a request reaches the Jetty `ServletContextHandler` that this constructor builds (line 86). |
| S2 | `Keys`: 5 new config keys: `web.securityHeaders` (on/off, default on), `web.frameOptions` (default `SAMEORIGIN`), `web.contentSecurityPolicy` (default `frame-ancestors 'self'`), `web.referrerPolicy` (default `strict-origin-when-cross-origin`), `web.hstsMaxAge` (default 1 year, sent only over HTTPS) | `src/main/java/org/traccar/config/Keys.java` (web keys at 943-1043 and 2241-2318) | Every existing web option is a `ConfigKey` in this class, for example `WEB_SAME_SITE_COOKIE` (line 2273) and `WEB_CACHE_CONTROL` (line 1020). Tool 3 shows `Keys.java` changed together with `WebServer.java` in 17 of its 76 commits. |
| S3 | `SecurityHeadersFilter` (**new class**, `implements jakarta.servlet.Filter`): `doFilter()` sets the headers, then calls `chain.doFilter()`; HSTS only if `request.isSecure()` or `X-Forwarded-Proto: https` | `src/main/java/org/traccar/web/SecurityHeadersFilter.java` (new) | Modelled on the existing filters found with `git grep "implements Filter"`: `OverrideFileFilter`, `MediaFilter`, `McpAuthFilter`, `OverrideTextFilter`. |
| S4 | `SecurityHeadersFilterTest` (**new unit test**): headers present, config switches, HSTS only on HTTPS | `src/test/java/org/traccar/web/SecurityHeadersFilterTest.java` (new) | No web-layer tests exist today, so I follow the existing JUnit + Mockito style in `src/test/java/org/traccar` (for example the `helper` and `forward` tests). |

---

### B2. Dependency analysis with tools

#### Tool 1: `jdeps` (static analysis)
`jdeps` (JDK 21) was run on the compiled server, `target/tracker-server.jar`, to list every class-level dependency inside `org.traccar` (33,778 lines). I chose it because it comes with the JDK, needs no plugin, and gives an objective list of both the outgoing dependencies of the SIS and the incoming callers across the whole server. I used the `-filter:none` option, because by default jdeps hides dependencies inside the same package, and most web classes are in `org.traccar.web`.

**Outgoing and incoming dependencies of `WebServer` (S1)**
![Tool 1: jdeps, outgoing and incoming dependencies of WebServer](https://github.com/ngyuheng2003/traccar/raw/assignment_low_en_dong/docs/impact-analysis/23052865/b2-tool1-jdeps.png)

`WebServer` directly registers `MediaFilter`, `OverrideFileFilter`, `ConsoleServlet`, `McpAuthFilter`, `CorsResponseFilter` and `ApiResourceConfig` (the REST API). Every one of them produces responses that will pass through the new filter, so they are level 1 in the CIS. Its other dependencies (`WebRequestLog`, `McpServerHolder`, `LoginService`, `OsmAndProtocol`) neither produce web pages nor read response headers, so I left them out. Only `Main` and `MainModule` depend on `WebServer`, so its constructor signature is safe to keep.

**Next ripple levels and users of `Keys` (S2)**
![Tool 1: jdeps, level 2 and 3 links and users of Keys](https://github.com/ngyuheng2003/traccar/raw/assignment_low_en_dong/docs/impact-analysis/23052865/b2-tool1-jdeps-2.png)

jdeps shows no direct link from `WebServer` to `WebModule`, because Guice connects them at run time (`Main` → `WebModule` → `OverrideTextFilter`, `AsyncSocketServlet`, `WellKnownServlet`). Together with `ApiResourceConfig` → `ResourceErrorHandler` and `OverrideTextFilter` → `ResponseWrapper`, this gives ripple levels 2 and 3. `Keys` is used by 144 classes, but only S1 and S3 will read the new keys, so this result is too broad: adding keys does not ripple to the other 143 classes.


#### Tool 2: `git grep` (static analysis, data and configuration dependency)
`git grep` was used to search the server source code, the configuration files and the `traccar-web` UI (a git submodule, so I added `--recurse-submodules`) for filter registrations, header names, config keys and inline code. I chose it because jdeps only sees compiled Java classes: it cannot see HTML pages, XML config or the web UI, and it cannot show data dependencies such as two classes writing the same header. `git grep` searches all of these in one command and gives the file name and line number of every match.

**Where filters are registered and who writes response headers**
![Tool 2a: git grep server, filters and response headers](https://github.com/ngyuheng2003/traccar/raw/assignment_low_en_dong/docs/impact-analysis/23052865/b2-tool2-git-grep-server.png)

Filters are registered in only two places: `WebServer.java` (lines 88, 120, 155, 163, 179) and `WebModule.java:25`. This confirms S1 and shows that `WebModule` matters for the filter order. Three classes already write response headers: `CorsResponseFilter` (CORS headers), `McpAuthFilter.java:77` (`WWW-Authenticate`) and `MediaFilter.java:66`. `MediaFilter.java:66` is the only place that already sets a security header (`Content-Security-Policy: sandbox`), a direct data dependency on the same header S3 will write, so S3 must not overwrite it.

**HTTPS detection, `web.*` keys and `customHead`**
![Tool 2a: git grep server, HTTPS detection, web keys and customHead](https://github.com/ngyuheng2003/traccar/raw/assignment_low_en_dong/docs/impact-analysis/23052865/b2-tool2-git-grep-server-2.png)

There is no `X-Forwarded-Proto` or `ForwardedRequestCustomizer` handling, so behind a TLS proxy the server cannot tell that a request was HTTPS, and `WebHelper.java:64` builds an `http` URL when `web.url` is not set. S3 therefore needs its own HTTPS check before sending HSTS. `OverrideTextFilter.java:98` injects the administrator's `customHead` HTML into every page, which a CSP may block. Text search also gives noise: `Jt808ProtocolDecoder` reads `Keys.WEB_URL` for a device protocol, which is unrelated to this CR.

**Inline code in the web pages and UI libraries**
![Tool 2b: git grep web UI, inline code and UI libraries](https://github.com/ngyuheng2003/traccar/raw/assignment_low_en_dong/docs/impact-analysis/23052865/b2-tool2-git-grep-web.png)

`traccar-web/index.html` has the `customHead` placeholder (line 14), an inline `<style>` (line 15) and an inline `onerror=` handler (line 28), and a CSP without `'unsafe-inline'` would block all three. `traccar-web/simple/index.html`, the page `debug.xml` uses, has 7 inline script or handler lines. The UI also depends on `maplibre-gl`, which uses `blob:` web workers, and on `@emotion/react` and `@mui/material`, which add `<style>` tags at run time.

**External map hosts and the debug configuration**
![Tool 2b: git grep web UI, external map hosts and debug config](https://github.com/ngyuheng2003/traccar/raw/assignment_low_en_dong/docs/impact-analysis/23052865/b2-tool2-git-grep-web-2.png)

The map code loads tiles and geocoding from 14 external hosts (the 15th match, `github.com`, is a link in a comment). A strict CSP would need `img-src`, `connect-src`, `worker-src` and `style-src` exceptions for them, which is why the default CSP in S2 is only `frame-ancestors 'self'`. `debug.xml` turns on `web.console`, so developers always run the H2 console, which the new headers must not break.

#### Tool 3: `git log` and `git blame` (version history, co-change)
`git log` and `git blame` were used on the fork's history to find files that changed together with the SIS (co-change) and to see when and why the relevant lines were written. I counted commits with `--full-history --no-merges`, so merge commits are not counted twice. I chose these tools because jdeps and `git grep` only show the code as it is today. The history shows hidden coupling between classes that do not call each other, and the maintainer's past decisions about similar changes.

**Files changed together with `WebServer`**
![Tool 3: git log, files changed together with WebServer](https://github.com/ngyuheng2003/traccar/raw/assignment_low_en_dong/docs/impact-analysis/23052865/b2-tool3-git-log-cochange.png)

`WebServer.java` changed in 76 commits since it moved to `src/main/java` in 2019. The file changed most often with it is `Keys.java` (17 times), which supports S2, followed by `MainModule.java` (11, level 1), `AsyncSocketServlet.java` (7, level 2) and `WebModule.java` (4, level 1). Some hits are noise: `DataManager` and `Context` no longer exist in the code, and `build.gradle` (11) changes with `WebServer` mostly for library upgrades. The `Notificator*` classes also co-changed, but only in bulk commits such as "Convert project to gradle" (977 files) and "Move from javax to jakarta" (418 files). I keep `build.gradle` and `Notificator*` in the CIS only as likely false positives.

**Pairwise co-change and the history of filter registration**
![Tool 3: git log, pairwise co-change and filter history](https://github.com/ngyuheng2003/traccar/raw/assignment_low_en_dong/docs/impact-analysis/23052865/b2-tool3-git-log-cochange-2.png)

For each CIS candidate, I counted how many of its commits also changed `WebServer.java`. Most web filters changed with `WebServer` in most of their commits (`OverrideFileFilter` 3 of 4, `ConsoleServlet` 3 of 5, `McpAuthFilter` 3 of 5, `CorsResponseFilter` 4 of 7), so a change to the filter chain has historically touched them together. `git log -G addFilter` lists the 7 commits that changed the filter registration lines. The newest filters (`OverrideFileFilter`, `MediaFilter`, `McpAuthFilter`) all use the `FilterHolder` + `addFilter` pattern that S1 will follow.

**The maintainer's past decisions (`git log -S` and `git blame`)**
![Tool 3: git log -S and git blame](https://github.com/ngyuheng2003/traccar/raw/assignment_low_en_dong/docs/impact-analysis/23052865/b2-tool3-git-blame.png)

`git blame` on `MediaFilter.java:66` shows that the maintainer added the media CSP recently (`d65c5f1a7`, 2026-09-06, "Set content security policy for media responses"), so security headers are a direction the project already follows. `git log -S HTTP_ONLY` shows that in 2024 a config key for the session cookie's `httpOnly` flag was added (`e246da64f`) and removed eight days later (`d941f5920`). The maintainer prefers fixed secure defaults to many switches, which is a risk for how the new keys would be accepted (B5).

#### Tool 4: `curl` against the running server (dynamic analysis)
I ran the **unchanged** server with a test config and used `curl` to request one URL of each response type, recording the real response headers as a "before" baseline. I chose a dynamic tool because security headers only exist at run time, in the HTTP response. Static tools can show where headers are written in the code, but not which headers a browser actually receives, and they cannot see pages served from third-party libraries such as the H2 console.

**The unchanged server running**
![Tool 4: unchanged server started on port 18082](https://github.com/ngyuheng2003/traccar/raw/assignment_low_en_dong/docs/impact-analysis/23052865/b2-tool4-server-started.png)

The server (`java -jar target/tracker-server.jar ../run.xml`) starts on Jetty 12.1.15 and listens on port 18082, with the H2 console and media path enabled and a local H2 test database.

**Headers of the web UI, the REST API and media**
![Tool 4: curl response headers before the change, web UI, API and media](https://github.com/ngyuheng2003/traccar/raw/assignment_low_en_dong/docs/impact-analysis/23052865/b2-tool4-curl-headers-before.png)

The web UI (`/`) returns only caching headers. The REST API (`/api/server`) adds four `Access-Control-Allow-*` headers from `CorsResponseFilter`, which do not overlap with the new headers. `/api/media` returns **401**, but still carries `content-security-policy: sandbox`, because `MediaFilter` sets it before `sendError()`. Headers set early in the chain survive error responses, which supports registering S3 first.

**Headers of the H2 console, WebSocket, `/.well-known` and a 404 page**
![Tool 4: curl response headers before the change, console, WebSocket, well-known and 404](https://github.com/ngyuheng2003/traccar/raw/assignment_low_en_dong/docs/impact-analysis/23052865/b2-tool4-curl-headers-before-2.png)

The H2 console (`200`), the WebSocket endpoint (`405`), `/.well-known/openid-configuration` (`200`) and a missing file (`404`) also carry no security headers. Across all 7 response types, none has `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy` or HSTS, and only `/api/media` has a CSP. This is the baseline the CR changes.

**The H2 console uses frames and inline JavaScript**
![Tool 4: H2 console uses frames and inline JavaScript](https://github.com/ngyuheng2003/traccar/raw/assignment_low_en_dong/docs/impact-analysis/23052865/b2-tool4-h2-console.png)

After logging in to my local test database, the H2 console served by `ConsoleServlet` is a `<frameset>` with 4 `<frame>`s from the same origin, and its login page has an inline `<script>` and 6 inline `onclick` / `onchange` handlers. With `X-Frame-Options: DENY` the console would be blank, and with a CSP without `'unsafe-inline'` its buttons would stop working. The static tools could not see these pages, because they are inside the H2 library jar (see the DIS in B4).

---

### B3. Candidate Impact Set (CIS) with ripple levels

| # | Component | Dependency type | Ripple level | How found | Action |
|---|---|---|---|---|---|
| S1 | `WebServer(Injector, Config)` constructor – `web/WebServer.java:75-111` (registers the new filter before `GuiceFilter`) | – | 0 (SIS) | git grep `addFilter`, tracing the request | **Modify** |
| S2 | `Keys` – `config/Keys.java` (5 new `web.*` config keys) | – | 0 (SIS) | existing `web.*` keys, git log (17 co-changes) | **Modify** |
| S3 | `SecurityHeadersFilter` – `web/SecurityHeadersFilter.java` (sets the headers on every response) | – | 0 (SIS) | existing filters (`git grep "implements Filter"`) | **Modify** (new class) |
| S4 | `SecurityHeadersFilterTest` – `web/SecurityHeadersFilterTest.java` in `src/test` | – | 0 (SIS) | existing JUnit + Mockito tests | **Modify** (new test) |
| C1 | `MainModule.provideWebServer()` – `MainModule.java:220-223`; `Main.java:123` (starts it) | call | 1 | jdeps (incoming), git log (11 and 8 co-changes) | Retest (server start-up) |
| C2 | `WebModule` – `web/WebModule.java:25-27` (Guice bindings run by `GuiceFilter`, `WebServer.java:88`) | configuration | 1 | git grep `filter("`, jdeps, git log (4 of 8) | Retest (filter order) |
| C3 | `ApiResourceConfig` + Jersey `/api/*` – `WebServer.java:184-189` | call | 1 | jdeps | Retest |
| C4 | `MediaFilter` – `api/MediaFilter.java:66` (already sets `Content-Security-Policy: sandbox`) | call + data (same header) | 1 | jdeps, git grep, curl | Retest (media must keep `sandbox`) |
| C5 | `OverrideFileFilter` – `web/OverrideFileFilter.java:55-77` (forwards app routes to `/index.html`) | call | 1 | jdeps, git grep, git log (3 of 4) | Retest |
| C6 | `ConsoleServlet` (`/console`, H2) – `web/ConsoleServlet.java`, `WebServer.java:94` | call | 1 | jdeps, curl | Retest |
| C7 | `McpAuthFilter` – `web/McpAuthFilter.java:77` (`WWW-Authenticate`) | call | 1 | jdeps, git grep | Retest (likely false positive) |
| C8 | `CorsResponseFilter` – `api/CorsResponseFilter.java:45-63` | call | 1 | jdeps, git grep, git log | Retest (likely false positive) |
| C9 | `WebHelper.retrieveWebUrl()` – `helper/WebHelper.java:54-66` (http or https?) | data | 1 | git grep| Retest |
| C10 | `traccar-web/index.html` (React UI page: inline `<style>`, `onerror=`, `customHead`) | data (page content vs CSP) | 1 | git grep | Retest |
| C11 | `traccar-web/simple/index.html` (7 inline scripts/handlers) | data | 1 | git grep | Retest |
| C12 | `debug.xml`, `setup/traccar.xml` (where `web.*` keys are set; `web.console=true`) | configuration | 1 | git grep, git log | Retest |
| C13 | `build.gradle`, `Notificator*` classes | co-change | 1 | git log | Retest (likely false positive) |
| C14 | `OverrideTextFilter` – `web/OverrideTextFilter.java:58-98` (rewrites HTML, injects `customHead`) | call (via C2) | 2 | jdeps, git grep | Retest |
| C15 | `AsyncSocketServlet` (`/api/socket`, WebSocket) – `api/AsyncSocketServlet.java` | call (via C2) | 2 | jdeps, git log (7 of 19) | Retest |
| C16 | `WellKnownServlet` (`/.well-known/*`, JSON) – `web/WellKnownServlet.java` | call (via C2) | 2 | jdeps, curl | Retest (likely false positive) |
| C17 | `ResourceErrorHandler` (API 4xx/5xx) – `api/ResourceErrorHandler.java:44` | call (via C3) | 2 | jdeps | Retest |
| C18 | Map layer: `traccar-web/src/map/*` (14 external tile/geocoder hosts, MapLibre `blob:` workers, MUI/Emotion styles) | data (via C10) | 2 | git grep | Retest |
| C19 | `ResponseWrapper` – `web/ResponseWrapper.java:25` (buffers HTML; headers must pass through) | call (via C14) | 3 | jdeps | Retest |

#### Ripple graph

![Ripple graph](https://github.com/ngyuheng2003/traccar/raw/assignment_low_en_dong/docs/impact-analysis/23052865/b3-ripple-graph.png)

---

### B4. Check the estimate

#### Manual trace (SIS → level 1 → level 2): `WebServer` → `WebModule` → `OverrideTextFilter`

1. **SIS:** `WebServer.java:88` registers `GuiceFilter` on `/*`. The new filter (S3) will be registered just before it, so it runs first and sets the headers on every response.
2. **Level 1:** `GuiceFilter` runs the filters bound in `WebModule`, and `WebModule.java:25` binds `OverrideTextFilter` to `/*`. Guice makes this link at run time, so jdeps cannot see it.
3. **Level 2:** `OverrideTextFilter` wraps the response in `ResponseWrapper` (line 63), which does not touch headers, and inserts the administrator's `customHead` HTML into the page (line 98).

**Result:** the new headers reach the browser unchanged. But the inserted `customHead` and the inline `<style>` and `onerror` code in `index.html` are now subject to the CSP, so `OverrideTextFilter` stays in the CIS as "retest" and the default CSP must not block scripts or styles.

#### Likely false positive (FPIS): `CorsResponseFilter` (C8)

jdeps, git grep, git log and the AI assistant all flagged it, because `WebServer` registers it and it also writes response headers. Reading `CorsResponseFilter.java:45-63` shows that it only adds `Access-Control-Allow-*` headers and never touches the new security headers, and Tool 4 confirms that the two sets of headers are independent. It needs a quick retest, not a change. The same applies to `McpAuthFilter` (C7), `WellKnownServlet` (C16) and `build.gradle` / `Notificator*` (C13).

#### Possible missed items (DIS)

- **H2 console pages:** `ConsoleServlet` sets up H2's console through reflection (`ConsoleServlet.java:45-62`), and its pages are inside the H2 library jar, so jdeps and git grep could not see them. Only running it (Tool 4) showed that it uses frames and inline JavaScript, which `X-Frame-Options: DENY` or a strict CSP would break.
- **The administrator's `customHead`:** this HTML is stored in the database, not in the code, so no tool could see it. A strict CSP could silently block scripts added there.
- **Other sites that embed Traccar in an `<iframe>`:** they are outside the repository, and `SAMEORIGIN` will block them, which is why `web.frameOptions` is configurable.

---

### B5. Effort, risk and tool reflection

**Size of the change** (based on the CIS in B3):

- **Modify: 4 components:** `WebServer.java`, `Keys.java`, and the new `SecurityHeadersFilter.java` and `SecurityHeadersFilterTest.java`.
- **Retest only: 19 components (C1–C19):** 15 real retests plus 4 likely false-positive checks (`McpAuthFilter`, `CorsResponseFilter`, `WellKnownServlet`, `build.gradle` / `Notificator*`). I also need to check the 3 possible DIS items (H2 console, `customHead`, iframe embedding).
- **Tests:** 1 new unit test class, because there are no existing web-layer tests.

**Risk: Medium.** The code change is small, sits in one place and follows an existing pattern (`FilterHolder` + `addFilter`), but it is **cross-cutting**: every HTTP response passes through the new filter, so 19 components need retesting. Its effects happen in the browser, where unit tests cannot catch them: a wrong default could break the map, the H2 console or other sites' iframe embedding, and HSTS is cached by browsers, so a mistake cannot be undone quickly. Teammates' CRs also edit `WebServer.java`, so merge conflicts are likely, and the maintainer removed a similar security config key in 2024, so the new keys may be questioned. The risk is not high because nothing in the database, REST API or device protocols changes, every header can be changed or switched off in `traccar.xml`, and HSTS is sent only over HTTPS.

**Tool reflection:**

| Tool | Strength | Limitation |
|---|---|---|
| jdeps | Finds every direct code link in the built program, such as the components that `WebServer` registers. | Cannot see links made at run time by Guice or reflection (`WebModule` → `OverrideTextFilter`), or code inside other jars (the H2 console pages). |
| git grep | Searches Java, HTML, XML and the `traccar-web` submodule at once, so it found the existing CSP in `MediaFilter` and the inline code in `index.html`. | Matches text only, so it also finds unrelated hits, such as `Keys.WEB_URL` in `Jt808ProtocolDecoder`. |
| git log / blame | Shows hidden links through files that change together (`Keys`, `AsyncSocketServlet`) and the maintainer's past decisions. | Files that changed together are not always related, such as `build.gradle` and `Notificator*` from bulk commits. |
| curl (running server) | Shows the real headers and pages, including the H2 console pages that no static tool could see. | Covers only the URLs I requested; other paths, such as OpenID login, are not checked. |




