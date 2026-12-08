# CR: HTTP Security Headers Filter (add configurable browser security headers to every Traccar web response)

**Student:** Low En Dong (23052865) · **Branch:** `assignment_low_en_dong` · **Analysed version:** fork `master` at `c007359` (9 Dec 2026), web UI submodule `traccar-web` at `b168d6e4` · **Issue:** https://github.com/ngyuheng2003/traccar/issues/8

---

## Part A: Impact Analysis in the Maintenance Process

### A1. Describe and classify the CR

**CR:** Add a servlet filter to Traccar's embedded Jetty web server so that every HTTP response carries `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy: strict-origin-when-cross-origin`, a `Content-Security-Policy`, and `Strict-Transport-Security` (HSTS, only when the request arrived over HTTPS). An administrator can change or switch off each header in `traccar.xml`.

**What works differently after the change:** today the server sends none of these headers. The only exception is `/api/media`, which sends `content-security-policy: sandbox` (see Tool 4). After the change, browsers will:
- refuse to show Traccar inside an `<iframe>` on another site,
- stop "sniffing" a different file type from downloads,
- (in every browser, not only recent ones) send only the site's origin as the `Referer` to map and tile providers,
- switch to HTTPS on their own after visiting the site once over HTTPS.

**Classification: Preventive (ISO/IEC 14764).** The missing headers are latent faults. Nothing has failed yet, but they leave the web UI open to clickjacking, MIME-sniffing and SSL-stripping attacks; our Tutorial 3 review listed them under Security as "Missing Standard HTTP Security Headers". The CR removes these weaknesses before they turn into real failures, which is preventive maintenance. It is not corrective, because no failure has been reported, and not perfective, because users get no new function; the system only becomes harder to attack.

### A2. Position impact analysis in the maintenance process

In the **ISO/IEC 14764** maintenance process, impact analysis takes place in the **Problem and Modification Analysis** activity (in IEEE 1219, the **Analysis** phase).

**Input:**
- the modification request: this CR and its GitHub issue,
- the current system: source code at `c007359`, configuration (`Keys.java`, `debug.xml`, `setup/traccar.xml`) and the `traccar-web` UI,
- the change history: 10,298 commits,
- our Tutorial 3 assessment of the system.

**Decision it supports:** whether to approve the CR, and in what form. For this CR the analysis showed four things:
- one filter registered in `WebServer` reaches every response path, so about 19 components must be retested,
- a strict CSP or `X-Frame-Options: DENY` would break the web UI and the H2 database console,
- the server cannot tell whether a request came over HTTPS when it sits behind a proxy.

So the decision is to **approve the CR with medium risk**, in this form:
- `SAMEORIGIN` instead of `DENY`,
- a cautious default CSP (`frame-ancestors 'self'`),
- HSTS only on HTTPS requests,
- a configuration key for every header.

This decision and the list of components to retest are the input to the next activity, Modification Implementation.

### A3. Impact sets

| Set | Definition (in my own words) | What it contains for this CR |
|---|---|---|
| **SIS** (Starting Impact Set) | The first list of parts I expect to edit directly, made before I trace any dependencies. | `WebServer` (registers the filter), `Keys` (5 new config keys), the new `SecurityHeadersFilter` and its new unit test. |
| **CIS** (Candidate Impact Set) | The SIS plus every part that the dependency analysis says *might* be affected, so it must be changed or at least retested. | The SIS plus 19 components whose responses pass through the new filter or that write the same headers, such as `MediaFilter`, `ConsoleServlet`, `OverrideTextFilter`, `AsyncSocketServlet`, the REST API, the web UI pages and the config files (full list in B3). |
| **AIS** (Actual Impact Set) | The parts that really have to change when the CR is implemented and tested. It is only known after implementation (Progress 3). | Expected: the 4 SIS items. `WebServer` may also need a path exception for `/console` if the H2 console needs a looser policy. |
| **FPIS** (False Positive Impact Set) | Parts in the CIS that turn out not to be affected (CIS minus AIS, ignoring retest-only items that pass). | Expected: `CorsResponseFilter`, `McpAuthFilter`, `WellKnownServlet`, and the co-change-only hits (`build.gradle`, `Notificator*`). |
| **DIS** (Discovered Impact Set) | Parts that are affected but that the analysis missed; they show up later during implementation or testing (AIS minus CIS). | Likely candidates: the H2 console pages inside the H2 library jar, the administrator's `customHead` HTML stored in the database, and other websites that embed Traccar in an `<iframe>`. |

### A4. Traceability versus dependency analysis

- **Traceability analysis** follows links *between different kinds of artefacts*, such as requirement → design → code → test. For example, it would go from a requirement "protect the UI against clickjacking" to the code and tests that implement it.
- **Dependency analysis** follows links *inside one kind of artefact*, mostly the source code: calls, data use, inheritance, configuration and files that change together. It shows how a change ripples from one part to the next.

**For this CR I rely mainly on dependency analysis.** Traccar has almost nothing to trace through:
- no requirements specification, design document or traceability matrix;
- its documentation is the README, Javadoc in `Keys.java`, the external website, and `openapi.yaml`, which describes only the JSON API and mentions no response headers (Tool 2 found no security-header names in it);
- there are no tests for the web layer (`src/test/java/org/traccar` has no `web` or `api` test folder).

The CR is also cross-cutting: the real question is "which response paths go through the filter chain", and that is a code and configuration dependency question. The only traceability links I use are CR → GitHub issue → this PR, and the Tutorial 3 finding that motivated the CR.

---

## Part B: Performing the Impact Analysis

### B1. Starting Impact Set (SIS)

| # | Component (to change directly) | File path | How I found it |
|---|---|---|---|
| S1 | `WebServer(Injector, Config)` constructor: register the new filter **before** `GuiceFilter` (line 88), so it is the outermost filter and covers the web UI, `/api`, `/console`, `/api/media` and error pages | `src/main/java/org/traccar/web/WebServer.java:75-111` | Keyword search `git grep addFilter`: every servlet filter in the server is registered in this class (lines 88, 120, 155, 163, 179). I also traced from the browser: a request reaches the Jetty `ServletContextHandler` that this constructor builds (line 86). |
| S2 | `Keys`: 5 new config keys: `web.securityHeaders` (on/off, default on), `web.frameOptions` (default `SAMEORIGIN`), `web.contentSecurityPolicy` (default `frame-ancestors 'self'`), `web.referrerPolicy` (default `strict-origin-when-cross-origin`), `web.hstsMaxAge` (default 1 year, sent only over HTTPS) | `src/main/java/org/traccar/config/Keys.java` (web keys at 943-1043 and 2241-2318) | Every existing web option is a `ConfigKey` in this class, for example `WEB_SAME_SITE_COOKIE` (line 2273) and `WEB_CACHE_CONTROL` (line 1020). Tool 3 shows `Keys.java` changed together with `WebServer.java` in 17 of its 76 commits. |
| S3 | `SecurityHeadersFilter` (**new class**, `implements jakarta.servlet.Filter`): `doFilter()` sets the headers, then calls `chain.doFilter()`; HSTS only if `request.isSecure()` or `X-Forwarded-Proto: https` | `src/main/java/org/traccar/web/SecurityHeadersFilter.java` (new) | Modelled on the existing filters found with `git grep "implements Filter"`: `OverrideFileFilter`, `MediaFilter`, `McpAuthFilter`, `OverrideTextFilter`. |
| S4 | `SecurityHeadersFilterTest` (**new unit test**): headers present, config switches, HSTS only on HTTPS | `src/test/java/org/traccar/web/SecurityHeadersFilterTest.java` (new) | No web-layer tests exist today, so I follow the existing JUnit + Mockito style in `src/test/java/org/traccar` (for example the `helper` and `forward` tests). |

### B2. Dependency analysis with tools

I ran every command myself in the Git Bash terminal of VS Code on my laptop (Windows 11, JDK 21.0.4, Gradle 9.8.2), on a fresh clone of the fork, and took all the screenshots myself. Each screenshot shows the exact commands with their unedited output.

#### Tool 1: `jdeps` (static analysis, class-level dependency graph)

I built the server (`./gradlew assemble`) and ran `jdeps -verbose:class -filter:none` on `target/tracker-server.jar`. `-filter:none` matters here: by default jdeps hides dependencies inside the same package, and most web classes are in `org.traccar.web`.

![Tool 1: jdeps, outgoing and incoming dependencies of WebServer](https://github.com/ngyuheng2003/traccar/raw/assignment_low_en_dong/docs/impact-analysis/23052865/b2-tool1-jdeps.png)

*Screenshot 1a: building the dependency list (33,778 lines), everything `WebServer` uses (17 classes) and who uses `WebServer` (`Main`, `MainModule`).*

![Tool 1: jdeps, level 2 and 3 links and users of Keys](https://github.com/ngyuheng2003/traccar/raw/assignment_low_en_dong/docs/impact-analysis/23052865/b2-tool1-jdeps-2.png)

*Screenshot 1b: the next ripple levels (`WebModule`, `OverrideTextFilter`, `ResponseWrapper`, `AsyncSocketServlet`, `WellKnownServlet`, `ResourceErrorHandler`) and the 144 classes that use `Keys`.*

**What it shows:**
- **Outgoing from S1:** `WebServer` directly uses and registers `MediaFilter`, `OverrideFileFilter`, `ConsoleServlet`, `McpAuthFilter`, `CorsResponseFilter`, `ApiResourceConfig` (the REST API) and `WebRequestLog`. Every one of them produces responses that will pass through the new filter, so they are **level 1**.
- `WebServer` also uses `WebRequestLog`, `McpServerHolder`, `LoginService` and `OsmAndProtocol` (the device client proxy). I read them and left them out of the CIS, because they neither produce web pages nor read response headers. For example, `WebRequestLog.log()` only reads the status code.
- **Incoming to S1:** only `Main` and `MainModule` (which creates the server in `provideWebServer()`), so the constructor signature is safe to keep.
- **Level 2:** jdeps shows no direct link from `WebServer` to `WebModule`. The link is made at run time by Guice (`Main` → `WebModule` → `OverrideTextFilter`, `AsyncSocketServlet`, `WellKnownServlet`). `ApiResourceConfig` → `ResourceErrorHandler` and `OverrideTextFilter` → `ResponseWrapper` give the next levels.
- `Keys` is used by **144** classes, but the new keys will be read only by S1/S3, so adding keys does not ripple to the other 143 classes.

#### Tool 2: `git grep` (static analysis, data and configuration dependency)

**2a: server code.** I asked three questions: where are filters registered, who already writes response headers, and does any security-header name already exist?

![Tool 2a: git grep server, filters and response headers](https://github.com/ngyuheng2003/traccar/raw/assignment_low_en_dong/docs/impact-analysis/23052865/b2-tool2-git-grep-server.png)

*Screenshot 2a-1: where filters are registered, who writes response headers, and the only existing security header (`MediaFilter.java:66`).*

![Tool 2a: git grep server, HTTPS detection, web keys and customHead](https://github.com/ngyuheng2003/traccar/raw/assignment_low_en_dong/docs/impact-analysis/23052865/b2-tool2-git-grep-server-2.png)

*Screenshot 2a-2: no HTTPS/proxy detection, the classes that read the `web.*` keys, and where `customHead` is injected.*

**What it shows:**
- Filters are registered in only two places: `WebServer.java` (lines 88, 120, 155, 163, 179) and `WebModule.java:25`. This confirms S1, and shows `WebModule` must be considered for the filter order.
- Three classes already write response headers: `CorsResponseFilter` (CORS headers), `McpAuthFilter.java:77` (`WWW-Authenticate`) and `MediaFilter.java:66`.
- **`MediaFilter.java:66` is the only place that already sets a security header (`Content-Security-Policy: sandbox`).** This is a direct data dependency on the same header S3 will write: S3 must not overwrite it.
- There is **no** `X-Forwarded-Proto` or `ForwardedRequestCustomizer` handling. Behind a TLS proxy the server cannot tell the request was HTTPS, and `WebHelper.java:64` builds an `http` URL when `web.url` is not set. So S3 needs its own HTTPS check before sending HSTS.
- `OverrideTextFilter.java:98` injects the administrator's `customHead` HTML into every page, which a CSP may block.
- Text search also gives noise: `Jt808ProtocolDecoder` reads `Keys.WEB_URL` for a device protocol, which is unrelated to this CR.

**2b: web UI and configuration files** (using `--recurse-submodules`, because `traccar-web` is a git submodule).

![Tool 2b: git grep web UI, inline code and UI libraries](https://github.com/ngyuheng2003/traccar/raw/assignment_low_en_dong/docs/impact-analysis/23052865/b2-tool2-git-grep-web.png)

*Screenshot 2b-1: inline code in the two web pages, and the UI libraries that need CSP exceptions.*

![Tool 2b: git grep web UI, external map hosts and debug config](https://github.com/ngyuheng2003/traccar/raw/assignment_low_en_dong/docs/impact-analysis/23052865/b2-tool2-git-grep-web-2.png)

*Screenshot 2b-2: external hosts used by the map code, and the `web.*` settings in `debug.xml`.*

**What it shows:**
- `traccar-web/index.html` has an inline `<style>` (line 15), an inline `onerror=` handler (line 28) and the `customHead` placeholder (line 14). A CSP without `'unsafe-inline'` would block all three.
- `traccar-web/simple/index.html` (used by `debug.xml`, `web.path`) has 7 inline script or handler lines.
- The map code loads tiles and geocoding from **14 external hosts** (the 15th match, `github.com`, is a link in a comment). It also depends on `maplibre-gl` (uses `blob:` web workers) and `@emotion/react` / `@mui/material` (add `<style>` tags at run time). A strict CSP would need `img-src`, `connect-src`, `worker-src` and `style-src` exceptions, which is why the default CSP in S2 is only `frame-ancestors 'self'`.
- `debug.xml` turns on `web.console`, so developers always run the H2 console.

#### Tool 3: `git log` and `git blame` (version history, co-change)

![Tool 3: git log, files changed together with WebServer](https://github.com/ngyuheng2003/traccar/raw/assignment_low_en_dong/docs/impact-analysis/23052865/b2-tool3-git-log-cochange.png)

*Screenshot 3a: the 76 commits that changed `WebServer.java`, and the files changed most often in the same commits.*

![Tool 3: git log, pairwise co-change and filter history](https://github.com/ngyuheng2003/traccar/raw/assignment_low_en_dong/docs/impact-analysis/23052865/b2-tool3-git-log-cochange-2.png)

*Screenshot 3b: for each CIS candidate, how many of its commits also changed `WebServer.java`, and the 7 commits that changed the filter registration lines.*

![Tool 3: git log -S and git blame](https://github.com/ngyuheng2003/traccar/raw/assignment_low_en_dong/docs/impact-analysis/23052865/b2-tool3-git-blame.png)

*Screenshot 3c: the `httpOnly` config key that was added and removed in 2024, and `git blame` on the filter registration and on the media CSP line.*

**What it shows:**
- `WebServer.java` changed in **76** commits since its move to `src/main/java` in 2019. The files changed most often together with it:
  - `Keys.java` (17 times), which supports S2,
  - `MainModule.java` (11), level 1,
  - `AsyncSocketServlet.java` (7 of its 19 commits), WebSocket at `/api/socket`, level 2,
  - `WebModule.java` (4 of 8), level 1.
- Pairwise counts: most web filters (`OverrideFileFilter` 3/4, `ConsoleServlet` 3/5, `McpAuthFilter` 3/5, `CorsResponseFilter` 4/7) changed with `WebServer` in most of their commits. A change to the filter chain has historically touched them together.
- Some hits are noise:
  - `DataManager` and `Context` no longer exist in the code.
  - The `Notificator*` classes co-changed only in bulk commits ("Convert project to gradle", 977 files; "Move from javax to jakarta", 418; "Fix imports ordering", 464; "Use singletons where possible", 42).
  - `build.gradle` (11) changes with `WebServer` mostly for library upgrades.

  I keep `build.gradle` and `Notificator*` in the CIS only as likely false positives.
- `git log -G addFilter` lists 7 commits that changed the filter registration lines in `WebServer`. The newest filters (`OverrideFileFilter`, `MediaFilter`, `McpAuthFilter`) all use the `FilterHolder` + `addFilter` pattern that S1 will follow.
- `git blame MediaFilter.java:66` shows the maintainer added the media CSP recently (`d65c5f1a7`, 2026-09-06, "Set content security policy for media responses"). So security headers are a direction the project already follows.
- A related history entry: in 2024 a config key for the session cookie's `httpOnly` flag was added (`e246da64f`) and removed eight days later (`d941f5920`). The maintainer prefers fixed secure defaults to many switches. This is a risk for how the new keys would be accepted (B5).

#### Tool 4: `curl` against the running server (dynamic analysis)

I ran the **unchanged** server (`java -jar target/tracker-server.jar ../run.xml`, with a test config: port 18082, H2 console and media path enabled, local H2 test database) and requested one URL of each response type to record the "before" state.

![Tool 4: unchanged server started on port 18082](https://github.com/ngyuheng2003/traccar/raw/assignment_low_en_dong/docs/impact-analysis/23052865/b2-tool4-server-started.png)

*Screenshot 4a: the unchanged server running on Jetty 12.1.15, listening on port 18082.*

![Tool 4: curl response headers before the change, web UI, API and media](https://github.com/ngyuheng2003/traccar/raw/assignment_low_en_dong/docs/impact-analysis/23052865/b2-tool4-curl-headers-before.png)

*Screenshot 4b: response headers of the web UI, the REST API and `/api/media`.*

![Tool 4: curl response headers before the change, console, WebSocket, well-known and 404](https://github.com/ngyuheng2003/traccar/raw/assignment_low_en_dong/docs/impact-analysis/23052865/b2-tool4-curl-headers-before-2.png)

*Screenshot 4c: response headers of the H2 console, the WebSocket endpoint, `/.well-known` and a 404 error page.*

**What it shows:**
- None of the 7 response types (web UI, REST API, media, console, WebSocket, `/.well-known`, 404 page) has `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy` or HSTS. Only `/api/media` has `content-security-policy: sandbox`. This is the baseline the CR changes.
- The `/api/media` request returns **401**, yet it still carries the CSP header set before `sendError()`. Headers set early in the chain survive error responses, which supports registering S3 first.
- The REST API answers with CORS headers only. These come from `CorsResponseFilter` and do not overlap with the new headers.

![Tool 4: H2 console uses frames and inline JavaScript](https://github.com/ngyuheng2003/traccar/raw/assignment_low_en_dong/docs/impact-analysis/23052865/b2-tool4-h2-console.png)

*Screenshot 4d: the H2 console's login page and, after logging in, its frameset.*

**What it shows:** after logging in to my local test database, the H2 console served by `ConsoleServlet` is a `<frameset>` with **4 `<frame>`s** from the same origin. Its login page has an inline `<script>` and 6 inline `onclick`/`onchange` handlers. With `X-Frame-Options: DENY` the console would be blank, and with a CSP without `'unsafe-inline'` its buttons would stop working. The static tools could not see these pages (see the DIS in B4).

#### Tool 5: AI assistant (Claude Code, model Claude Opus 5.5)

I used the AI assistant to suggest which parts of Traccar could be affected and to help run and read Tools 1–4. I did not accept any AI answer without checking it in the code or in a tool's output.

Prompts I used (exact text, typos kept):
> 1. "…so if this one can use for assigmnet 10% and for future task in the whole assignment is it suitable and meet all demand from beginning to the end? help me to check detailly . i dont want do halfway then have problem." *(about the HTTP Security Headers Filter CR)*
> 2. "ok so i choose to do HTTP Security Headers Filter. help me to do the Assignment (10%) Impact Analysis … so help me to do now for HTTP Security Headers Filter for Assignment (10%) Impact Analysis"

**What the AI suggested and how I checked it:**

| AI suggestion | How I checked it | Result |
|---|---|---|
| The H2 console uses frames, so `X-Frame-Options: DENY` would break it | Tool 4: 4 `<frame>` tags after login; `ConsoleServlet` registered at `WebServer.java:94` (Tool 1) | **Confirmed**: use `SAMEORIGIN`; `ConsoleServlet` in CIS; H2 pages are a DIS |
| A strict CSP would break the React UI (inline styles, MapLibre workers, external map tiles) | Tool 2b: `index.html:15`, `:28`; `maplibre-gl`, `@emotion/react`; 14 external hosts | **Confirmed**: default CSP limited to `frame-ancestors 'self'` |
| Admin `customHead` HTML would be blocked by CSP | Tool 2a: `OverrideTextFilter.java:98`; Tool 2b: `index.html:14` | **Confirmed**: `OverrideTextFilter` in CIS; the stored value is a DIS |
| HSTS cannot be decided correctly behind a reverse proxy | Tool 2a: no `X-Forwarded-Proto` / `ForwardedRequestCustomizer`; `WebHelper.java:64` builds `http` URLs | **Confirmed**: S3 checks `X-Forwarded-Proto`; `WebHelper` in CIS |
| `AsyncSocketServlet` (live updates over WebSocket) could be blocked by CSP `connect-src` | Tool 1: `WebModule` → `AsyncSocketServlet`; Tool 3: co-changed 7 of 19 | **Confirmed** as retest |
| `CorsResponseFilter` also writes headers and could conflict | Read `CorsResponseFilter.java:45-63`: only `Access-Control-*`; Tool 4: CORS headers independent | **Rejected**: false positive (B4) |
| Teammates' CRs also edit `WebServer.java` (merge conflicts) | Project risk, not a code dependency | Kept as a **risk** in B5 |

### B3. Candidate Impact Set (CIS) with ripple levels

🤖 = suggested by the AI assistant, then checked with the tool named.

| # | Component | Dependency type | Ripple level | How found | Action |
|---|---|---|---|---|---|
| S1–S4 | See B1 | – | 0 (SIS) | Keyword search, tracing the request, reading the issue | **Modify** |
| C1 | `MainModule.provideWebServer()` – `MainModule.java:220-223`; `Main.java:123` (starts it) | call | 1 | jdeps (incoming), git log (11 and 8 co-changes) | Retest (server start-up) |
| C2 | `WebModule` – `web/WebModule.java:25-27` (Guice bindings run by `GuiceFilter`, `WebServer.java:88`) | configuration | 1 | git grep `filter("`, jdeps, git log (4 of 8) | Retest (filter order) |
| C3 | `ApiResourceConfig` + Jersey `/api/*` – `WebServer.java:184-189` | call | 1 | jdeps | Retest |
| C4 | `MediaFilter` – `api/MediaFilter.java:66` (already sets `Content-Security-Policy: sandbox`) | call + data (same header) | 1 | jdeps, git grep, curl | Retest (media must keep `sandbox`) |
| C5 | `OverrideFileFilter` – `web/OverrideFileFilter.java:55-77` (forwards app routes to `/index.html`) | call | 1 | jdeps, git grep, git log (3 of 4) | Retest |
| C6 | `ConsoleServlet` (`/console`, H2) – `web/ConsoleServlet.java`, `WebServer.java:94` | call | 1 | jdeps, curl, 🤖 AI | Retest |
| C7 | `McpAuthFilter` – `web/McpAuthFilter.java:77` (`WWW-Authenticate`) | call | 1 | jdeps, git grep | Retest (likely false positive) |
| C8 | `CorsResponseFilter` – `api/CorsResponseFilter.java:45-63` | call | 1 | jdeps, git grep, git log, 🤖 AI | Retest (likely false positive) |
| C9 | `WebHelper.retrieveWebUrl()` – `helper/WebHelper.java:54-66` (http or https?) | data | 1 | git grep, 🤖 AI | Retest |
| C10 | `traccar-web/index.html` (React UI page: inline `<style>`, `onerror=`, `customHead`) | data (page content vs CSP) | 1 | git grep, 🤖 AI | Retest |
| C11 | `traccar-web/simple/index.html` (7 inline scripts/handlers) | data | 1 | git grep | Retest |
| C12 | `debug.xml`, `setup/traccar.xml` (where `web.*` keys are set; `web.console=true`) | configuration | 1 | git grep, git log | Retest |
| C13 | `build.gradle`, `Notificator*` classes | co-change | 1 | git log | Retest (likely false positive) |
| C14 | `OverrideTextFilter` – `web/OverrideTextFilter.java:58-98` (rewrites HTML, injects `customHead`) | call (via C2) | 2 | jdeps, git grep, 🤖 AI | Retest |
| C15 | `AsyncSocketServlet` (`/api/socket`, WebSocket) – `api/AsyncSocketServlet.java` | call (via C2) | 2 | jdeps, git log (7 of 19), 🤖 AI | Retest |
| C16 | `WellKnownServlet` (`/.well-known/*`, JSON) – `web/WellKnownServlet.java` | call (via C2) | 2 | jdeps, curl | Retest (likely false positive) |
| C17 | `ResourceErrorHandler` (API 4xx/5xx) – `api/ResourceErrorHandler.java:44` | call (via C3) | 2 | jdeps | Retest |
| C18 | Map layer: `traccar-web/src/map/*` (14 external tile/geocoder hosts, MapLibre `blob:` workers, MUI/Emotion styles) | data (via C10) | 2 | git grep, 🤖 AI | Retest |
| C19 | `ResponseWrapper` – `web/ResponseWrapper.java:25` (buffers HTML; headers must pass through) | call (via C14) | 3 | jdeps | Retest |

#### Ripple graph

![Ripple graph](https://github.com/ngyuheng2003/traccar/raw/assignment_low_en_dong/docs/impact-analysis/23052865/b3-ripple-graph.png)

The graph reads left to right: the SIS (green) → level 1 → level 2 → level 3. Edge colours show the dependency type. Grey dashed boxes are likely false positives, and red dashed boxes are the possible DIS items from B4, which no tool found directly.

### B4. Check the estimate

#### Manual trace: S1 `WebServer` → level 1 `WebModule` → level 2 `OverrideTextFilter`

1. **S1:** `WebServer.java:88` registers `GuiceFilter` on `/*` for all dispatcher types. The new `SecurityHeadersFilter` (S3) will be registered just before this line, so it runs first and sets the headers on the real response before it calls `chain.doFilter()`.
2. **Level 1:** `GuiceFilter` runs the filters bound in the Guice injector. That injector is created in `Main.java:116` with `new WebModule()`, and `WebModule.java:25` binds `filter("/*").through(OverrideTextFilter.class)`. This is a configuration dependency that jdeps cannot see from `WebServer` (Tool 1 shows only `Main` → `WebModule`).
3. **Level 2:** `OverrideTextFilter.doFilter()`:
   - skips `/api` (line 58),
   - wraps the response in `ResponseWrapper` (line 63). `ResponseWrapper` `extends HttpServletResponseWrapper` (`ResponseWrapper.java:25`) and overrides only `getOutputStream()` and `flushBuffer()`, so the headers set by S3 pass through unchanged,
   - returns early for committed, 3xx+ or `HEAD` responses (line 67),
   - writes the administrator's `customHead` into the page at line 98, replacing `<!--${customHead}-->` at `index.html:14`.
4. **Result:** the headers survive this path. But the HTML that line 98 inserts, plus the inline `<style>` (`index.html:15`) and `onerror` (`index.html:28`), is now controlled by the CSP from S3. So `OverrideTextFilter` correctly stays in the CIS as "retest", and the default CSP must not restrict `script-src` or `style-src`. Tool 4 confirms the other half: a header set before `sendError()` still appears on the 401 from `/api/media`.

#### Likely false positive: `CorsResponseFilter` (C8)

Four sources flagged it:
- jdeps (`WebServer` → `CorsResponseFilter`),
- git grep (it writes response headers),
- git log (4 of its 7 commits also changed `WebServer`),
- the AI assistant.

Reading `CorsResponseFilter.java:45-63` shows it checks and adds only the four `Access-Control-Allow-*` headers. It never reads or overwrites CSP, `X-Frame-Options`, HSTS, `Referrer-Policy` or `nosniff`. It runs only for `/api/*` JSON responses, which browsers do not render as pages, so CSP and `X-Frame-Options` have no effect there. Tool 4 confirms that the CORS headers on `/api/server` are independent of the new ones. A quick CORS check is enough; it will not need any change. The same reasoning applies to `McpAuthFilter` (C7), `WellKnownServlet` (C16) and the co-change-only `build.gradle`/`Notificator*` (C13). No new library is needed, because `jakarta.servlet.Filter` is already on the classpath.

#### Possible missed item (DIS): the H2 console pages (reflection + third-party templates)

`ConsoleServlet` extends H2's `JakartaWebServlet` and configures it **through reflection** (`ConsoleServlet.java:45-62`: `getDeclaredField("server")`, `setAccessible(true)`, `invoke("setAllowOthers")`). The HTML pages it serves are not in our repository; they are packed inside `target/lib/h2-2.5.252.jar`. jdeps on `tracker-server.jar` and git grep over our source could not see them. Only running the console (Tool 4) showed that it is a 4-frame `<frameset>` with inline JavaScript. If the implementation used `X-Frame-Options: DENY`, `frame-ancestors 'none'`, or a CSP without `'unsafe-inline'`, the developer console would break. Nobody would notice in unit tests, because it is enabled in `debug.xml` and used only by developers.

Two more items the tools could not see:
- **The `customHead` value:** HTML/JavaScript the administrator saves in the server attributes (database table `tc_servers`), injected at run time by `OverrideTextFilter.java:98`. A strict CSP would silently block things like analytics or chat scripts added there.
- **Other websites that embed Traccar in an `<iframe>`:** they sit outside the repository, and `SAMEORIGIN` will block them. This is why `web.frameOptions` is configurable.

### B5. Effort, risk and tool reflection

**Size of the change:**
- **Modify: 4 components.** Two existing files (`WebServer.java`, `Keys.java`) and two new files (`SecurityHeadersFilter.java`, `SecurityHeadersFilterTest.java`), roughly 150 lines in total.
- **Retest: 19 components (C1–C19).** 15 real retests plus 4 likely false positives (C7, C8, C13, C16). I also need to check the 3 possible DIS items (H2 console, `customHead`, iframe embedding).
- **Rough effort:** about 1 day to implement and unit-test, plus about 1 day of manual browser testing. The browser tests cover the web UI and map, live WebSocket updates, media, the H2 console, error pages, and HTTPS behind a reverse proxy for HSTS. Traccar has no automated web tests, so this part is manual.

**Risk: Medium.**
- **Why it is not low:** the code change is small, sits in one place and follows an existing pattern (`FilterHolder` + `addFilter`, as at `WebServer.java:153-155`). But it is **cross-cutting**: every HTTP response passes through it, so 19 components need retesting. The effects happen **in the browser**, where unit tests cannot catch them. A wrong default would break the map, the H2 console or customers' iframe embedding. HSTS is cached by browsers for the whole `max-age`, so a mistake cannot be undone quickly.
- **Project risks:**
  - teammates' CRs also edit `WebServer.java`, so merge conflicts are likely;
  - Tool 3 shows the maintainer removed a similar security config key in 2024, so the new keys may be questioned.
- **Why it is not high:** nothing in the database, REST API or device protocols changes, every header can be changed or switched off in `traccar.xml`, and HSTS is sent only over HTTPS.

**Tool reflection:**

| Tool | Strength | Limitation |
|---|---|---|
| **jdeps** (static) | Lists every compiled class-to-class link, so the 7 components that `WebServer` wires up directly were found quickly. | Cannot see links made at run time by Guice or reflection (`WebServer` → `WebModule` → `OverrideTextFilter`), or code inside other jars (the H2 console pages). |
| **git grep** (static, data/config) | Searches Java, HTML, XML and the `traccar-web` submodule in one command, so it found the existing CSP in `MediaFilter`, the inline code in `index.html` and the missing HTTPS detection. | Matches text only. It returns unrelated hits (`Keys.WEB_URL` in `Jt808ProtocolDecoder`) and cannot tell whether a match really affects the change. |
| **git log / git blame** (history) | Shows hidden coupling (`Keys`, `AsyncSocketServlet`, `WebModule` change together with `WebServer`) and the maintainer's past decisions (media CSP, removed `httpOnly` key). | Files that changed in the same commit are not always related (`build.gradle`, `Notificator*` came from version bumps and bulk refactors). |
| **curl on the running server** (dynamic) | Shows the real headers and pages, including third-party H2 pages that no static tool could see, and gives a "before" baseline to compare against after implementation. | Covers only the requests I sent. Paths I did not request (for example OpenID login) are not checked. |
| **AI assistant** (Claude Code) | Quickly proposed browser-side risks (frames, inline scripts, HSTS behind a proxy) that are hard to find with code tools alone. | One suggestion was a false positive (`CorsResponseFilter`), so every answer had to be checked against the code and the other tools. |

<details>
<summary>Commands used (to reproduce)</summary>

```bash
git clone https://github.com/ngyuheng2003/traccar.git && cd traccar
git checkout -b assignment_low_en_dong
git submodule update --init traccar-web
./gradlew assemble                                    # JDK 21
jdeps -verbose:class -filter:none --multi-release 21 target/tracker-server.jar > jdeps_all.txt
git grep -n -E 'addFilter|filter\("' -- src/main/java
git grep -n -E 'setHeader\(|getHeaders\(\)\.add' -- src/main/java
git grep --recurse-submodules -n -E '<style>|onerror=|\$\{customHead\}' -- traccar-web/index.html
for c in $(git log --full-history --no-merges --format=%H -- src/main/java/org/traccar/web/WebServer.java); do
  git show --name-only --format= $c; done | grep -v 'WebServer.java$' | sort | uniq -c | sort -rn | head -14
java -jar target/tracker-server.jar ../run.xml        # web.port=18082, web.console=true, media.path set
curl -s -D - -o /dev/null http://localhost:18082/      # and /api/server, /api/media/1/x.jpg, /console/, ...
```
</details>

---
🤖 Generated with [Claude Code](https://claude.com/claude-code)
