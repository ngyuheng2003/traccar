# CR: Standardize authentication and password-policy error responses

## Part A: Impact Analysis in the Maintenance Process

### A1. Describe and classify the CR

**CR**: For password login through `POST /api/session`, return consistent JSON containing a stable `code` and a safe `message` for invalid credentials and a required TOTP code. 

**Issue**: https://github.com/ngyuheng2003/traccar/issues/11

**Classification**: *Perfective maintenance (ISO/IEC 14764)*

The CR improves the existing API's error contract and maintainability: callers can distinguish two failures through stable codes, instead of interpreting exception text. It also has a preventive security benefit by hiding internal details. 

### A2. Position impact analysis in the maintenance process

**Phase**: Using the **IEEE 1219** maintenance process, before design and implementation, impact analysis takes place during **Analysis**.

**Inputs:** 

- Issue [#11](https://github.com/ngyuheng2003/traccar/issues/11) and its acceptance criteria
- Existing authentication and error-handling source code
- API specification (`openapi.yaml`)
- Frontend login code
- Git history

**Decision supported:** For this CR, the analysis supports deciding whether to proceed with the proposed JSON error contract and estimating its scope, effort and regression risk. 

It identifies which components may need modification or retesting, as the shared error handler also handles unrelated API errors. It also helps determine how to introduce stable error codes while preserving HTTP 401, the `WWW-Authenticate: TOTP` challenge header, and successful authentication behavior.

### A3. Define the impact sets

| Impact set                           | Definition                                                   | What it contains for this CR                                 |
| ------------------------------------ | ------------------------------------------------------------ | ------------------------------------------------------------ |
| **SIS** (Starting Impact Set)        | Those initial components expected to change directly, before tracing their dependencies. | `SessionResource`, `ResourceErrorHandler`, `openapi.yaml`, and new types needed to represent the structured authentication errors. |
| **CIS** (Candidate Impact Set)       | The SIS plus components that depend on its classes, configuration or response contract and may therefore need modification or regression testing. | SIS plus `ApiResourceConfig`, `LoginPage.jsx`, `WebServer`, `McpApiInvoker` and the OpenAPI reader `McpToolRegistry`. |
| **AIS** (Actual Impact Set)          | Components confirmed to be affected after implementation and verification. Before implementation, an expected AIS can be estimated. | **Expected** changes: modify `ResourceErrorHandler`, `SessionResource` and `openapi.yaml`; create `AuthErrorException`, `AuthErrorResponse`, `ResourceErrorHandlerTest` and `SessionResourceTest`.|
| **FPIS** (False Positive Impact Set) | Components investigated as candidates but then found not to be affected within this CR's scope. | `McpToolRegistry` is a likely false positive because it reads OpenAPI GET tool definitions rather than POST response schemas. Background notification code is another likely false positive investigated through historical co-change. |
| **DIS** (Discovered Impact Set)      | Affected components missed by the original CIS and discovered during later implementation or verification. | Possible examples are external API clients or deployment middleware that depend on the old error text and were absent from the original estimate. |

### A4. Traceability versus dependency analysis

**Traceability analysis**

It follows documented links between requirements, design, code and tests to identify the artefacts associated with a change request.

**Dependency analysis** 

It follows relationships between software components, such as calls, exception propagation, configuration and shared response data, to identify how a change may affect other components.

**My choice**

I will mainly rely on **dependency analysis** for this CR. Issue [#11](https://github.com/ngyuheng2003/traccar/issues/11) provides the requirements and acceptance criteria, while `openapi.yaml` provides the API specification, but the available materials do not provide a complete requirement-to-design-to-test traceability matrix. 

Therefore, I have to inspect how `SessionResource` produces authentication errors, how `ResourceErrorHandler` converts exceptions into responses, and how the frontend login page handles those responses. 

These dependencies will help identify components that may need modification or regression testing.

##  Part B: Performing the Impact Analysis

### B1. Identify the SIS

The following components form my initial Starting Impact Set. They are expected to change directly to implement the JSON contract for invalid credentials and the TOTP challenge. New classes are proposed design choices, not existing files.

| Component                           | File path                                                    | Expected change                                              | How found                                                    |
| ----------------------------------- | ------------------------------------------------------------ | ------------------------------------------------------------ | ------------------------------------------------------------ |
| `ResourceErrorHandler.toResponse()` | `src/main/java/org/traccar/api/ResourceErrorHandler.java` (L44) | Add handling for the supported authentication errors that produces JSON with a stable code and safe message while preserve existing behaviour for unrelated errors. | Searched for `ResourceErrorHandler` and `toResponse` in the codebase, then inspect how the mapper constructs response bodies and uses the stack-trace setting. |
| `SessionResource.add()`             | `src/main/java/org/traccar/api/resource/SessionResource.java` (L119) | Distinguish invalid credentials from a required TOTP code using an explicit error signal | Located `@Path("session")` and the `@POST` method, then read the `CodeRequiredException` catch and invalid-credentials branch. |
| Proposed `AuthErrorException`       | `src/main/java/org/traccar/api/AuthErrorException.java`      | Introduce a typed authentication exception carrying the selected application code, safe message and response metadata, so the mapper can identify supported errors without matching exception text or treating every 401 the same way. | Proposed after comparing the two 401 branches mentioned above and inspecting the existing exception-handling pattern. |
| Proposed `AuthErrorResponse`        | `src/main/java/org/traccar/api/AuthErrorResponse.java`       | Define a response model containing the `code` and `message` fields. | That's required JSON format I proposed in Issue [#11](https://github.com/ngyuheng2003/traccar/issues/11). |
| Login API specification             | `/session` POST in `openapi.yaml`, starting at line 1577     | Document the JSON error schema, both application codes, HTTP 401 and the `WWW-Authenticate: TOTP` response header. | Searched for `/session` and inspected its POST responses; the current 401 response has no documented body schema. |



### B2. Dependency analysis with tools

#### Tool 1: Static analysis with `jdeps`

I compile four existing classes: 

- `ResourceErrorHandler`
- `SessionResource`
- `ApiResourceConfig` 
- `SecurityRequestFilter`

After compilation, I use `jdeps` to inspect their class dependencies.

![jdeps class dependency output](https://raw.githubusercontent.com/ngyuheng2003/traccar/assignment_wang_yingqi/docs/impact-analysis/23050522/01-jdeps-result.png)

The output shows that `ApiResourceConfig` depends on `ResourceErrorHandler`. Reading the source confirms that it registers the error handler. This identifies a component that depends directly on a SIS item.

Also, the output shows that `ResourceErrorHandler` depends on `Config` and `Keys`, while `SessionResource` depends on `CodeRequiredException`, `LoginService` and `LogAction`. 

The first relationship is an outward-impact candidate: `ApiResourceConfig` depends on the changed mapper. The other relationships point in the opposite direction: they identify components used by the SIS. 

#### Tool 2: Git history and co-change analysis

I select `ResourceErrorHandler.java` for Git history analysis as it is part of my SIS and controls <u>how exceptions become HTTP error responses</u>. It is shared by multiple API endpoints and its history may reveal related components that need further inspection for this CR.

**1. Find relevant commits**

`git log --oneline -10 -- src/main/java/org/traccar/api/ResourceErrorHandler.java`

![ResourceErrorHandler commit history](https://raw.githubusercontent.com/ngyuheng2003/traccar/assignment_wang_yingqi/docs/impact-analysis/23050522/02-relevant-commits.png)

I selected `6e8f85734 Add option to disable API stack traces` because its title relates to API stack traces, which directly relates to the requirement to hide internal details. I also selected `e79703ce3 Add notificator async methods` to investigate why an asynchronous notification change required changes to the shared error handler.

**2. Inspect the configuration co-change**

`git show --name-only 6e8f85734`

The file list shows that `ResourceErrorHandler.java` and `Keys.java` changed together. I then checked the diff:

`git show 6e8f85734`

![Files changed in commit 6e8f85734](https://raw.githubusercontent.com/ngyuheng2003/traccar/assignment_wang_yingqi/docs/impact-analysis/23050522/03-cochange-6e8f85734.png)

`Keys.java` introduced `WEB_SHOW_STACK_TRACES`. `ResourceErrorHandler` reads this setting to choose between a stack trace and an exception message. This confirms a configuration dependency.

![Stack-trace configuration changes](https://raw.githubusercontent.com/ngyuheng2003/traccar/assignment_wang_yingqi/docs/impact-analysis/23050522/04-cochange-6e8f85734.png)

For my CR, supported authentication errors must return safe JSON whether this setting is true or false. I therefore test the mapper under both setting values.

**3. Inspect the asynchronous-error co-change**

```powershell
git show --name-only e79703ce3
```

![Files changed in commit e79703ce3](https://raw.githubusercontent.com/ngyuheng2003/traccar/assignment_wang_yingqi/docs/impact-analysis/23050522/05-cochange-e79703ce3.png)

This commit changed `ResourceErrorHandler` together with `NotificationResource`, `NotificationManager` and `Notificator`. I checked the mapper diff:

```powershell
git show e79703ce3 -- src/main/java/org/traccar/api/ResourceErrorHandler.java
```

![Exception-unwrapping changes](https://raw.githubusercontent.com/ngyuheng2003/traccar/assignment_wang_yingqi/docs/impact-analysis/23050522/06-cochange-e79703ce3.png)

The diff added exception unwrapping for `CompletionException` and `ExecutionException`. This allows the mapper to inspect the original exception inside a wrapper.

For my CR, unwrapping must remain in place before identifying a supported authentication error. Regression tests should cover wrapped authentication errors and preserve existing handling of unrelated wrapped exceptions.


#### Tool 3: Source search with `git grep`

I use source search to find components that use the API configuration associated with the shared error handler.

Commands:

`git grep -n -F "ApiResourceConfig.create" -- src/main/java`

`git grep -n -F "ResourceErrorHandler.class" -- src/main/java`

Additional search for consumers of the API specification:

`git grep -n -F "openapi.yaml" -- src/main/java/org/traccar/web`

![Source search for API configuration and mapper registration](https://raw.githubusercontent.com/ngyuheng2003/traccar/assignment_wang_yingqi/docs/impact-analysis/23050522/07-git-grep.png)

The first search found calls to `ApiResourceConfig.create()` in `WebServer.java:184` and `McpApiInvoker.java:48`. The second found `ResourceErrorHandler.class` in `ApiResourceConfig.java:37`. Reading the surrounding code confirms that `ApiResourceConfig` registers the error handler.

This identifies a two-level dependency path from the SIS outward: `ResourceErrorHandler` -> `ApiResourceConfig` -> `WebServer` / `McpApiInvoker`. Here, the arrows show outward impact tracing: the later component depends on the earlier one.

These components are regression-test candidates because they use the configuration containing the shared mapper. 

The additional search identifies `McpToolRegistry`, which loads `openapi.yaml`. This makes it a level-1 data/configuration candidate from the SIS specification; B4 checks whether it actually consumes the changed part of that file. Separately, `LoginPage.jsx` consumes `POST /api/session` and checks HTTP 401 and `WWW-Authenticate: TOTP`, so it is a level-1 response-contract dependent even though it does not import a Java class.

### B3. Build the CIS with ripple levels

Each level follows a component that **depends on an earlier component**, rather than a component that the SIS calls. Level 0 contains the five SIS components; levels 1 and 2 contain their candidate dependents.

| Component | Dependency | Ripple level | How found | Action |
| --- | --- | --- | --- | --- |
| `api/ResourceErrorHandler.java` | SIS: converts exceptions into responses | 0 | Inspected `toResponse()` | Modify |
| `api/resource/SessionResource.java` | SIS: signals the two supported login failures | 0 | Inspected `POST /api/session` | Modify |
| `api/AuthErrorException.java` | SIS: proposed typed authentication failure | 0 | Proposed after comparing the two 401 branches | Create |
| `api/AuthErrorResponse.java` | SIS: proposed JSON response model | 0 | Derived from the required `code` and `message` fields | Create |
| `/session` POST of `openapi.yaml` | SIS: defines the public login-response contract | 0 | Inspected the existing 401 documentation | Modify |
| `api/ApiResourceConfig.java` | Registers `ResourceErrorHandler` | 1 | `jdeps`, `git grep` and source inspection | Retest mapper registration and response mapping |
| `traccar-web/src/login/LoginPage.jsx` | Consumes the response from `SessionResource` | 1 | Inspected the login request and its 401/TOTP handling | Retest login and challenge handling |
| `web/McpToolRegistry.java` | Reads the SIS API specification | 1 | Searched for `getResourceAsStream("openapi.yaml")` | Inspect whether changed schemas are consumed; refine in B4 |
| `web/WebServer.java` | Calls level-1 `ApiResourceConfig.create()` to serve the API | 2 | `git grep` and source inspection | Retest the HTTP API response path |
| `web/McpApiInvoker.java` | Calls level-1 `ApiResourceConfig.create()` for its internal Jersey handler | 2 | `git grep` and source inspection | Check compatibility of the shared mapper on existing GET error paths |

**Ripple Graph**

Arrows below mean outward impact tracing: the component on the right depends on the component on the left.

![Authentication error response ripple graph](https://raw.githubusercontent.com/ngyuheng2003/traccar/assignment_wang_yingqi/docs/impact-analysis/23050522/08-ripple-graph.png)


### B4. Check the estimate

**Manual trace: `ResourceErrorHandler` (SIS) -> `ApiResourceConfig` (level 1) -> `WebServer` (level 2)**

1. `ResourceErrorHandler`
   At `api/ResourceErrorHandler.java:30`, the class implements `ExceptionMapper<Exception>`. Its `toResponse()` method at line 44 converts exceptions into HTTP responses.
2. `ApiResourceConfig`
   At `api/ApiResourceConfig.java:32–37`, `create()` registers `ResourceErrorHandler.class` through `registerClasses(...)`. This connects the mapper to the API configuration.
3. `WebServer`
   At `web/WebServer.java:184–189`, `WebServer` calls `ApiResourceConfig.create()` and uses the returned configuration to install the Jersey servlet at `/api/*`.

Manual trace confirms the registration and call relationships identified in B2: <u>A change to the mapper can affect error responses served through this API configuration.</u> 

**Likely false positive: `McpToolRegistry`**

`McpToolRegistry` reads `openapi.yaml`, so it is a candidate dependent of the SIS. However, its constructor selects GET operations marked `x-mcp`, and `parseTool()` reads their input parameters. This CR changes the POST `/session` response documentation and introduces a response schema, neither of which is consumed by that logic. No source modification or dedicated tool-definition regression test is expected for this scoped change, so it is removed from the active retest estimate.

**Scope of the `McpApiInvoker` check**

`McpApiInvoker` constructs its Jersey handler through `ApiResourceConfig`, but currently issues GET requests. It does not call the modified password-login POST. The proposed check concerns preservation of unrelated errors through the shared mapper, not a claim that MCP consumes the new login JSON.

**Likely false positive: `NotificationManager`**

`NotificationManager` was investigated because it changed together with the mapper in commit `e79703ce3`. This was a historical lead, not evidence that it depends on the SIS. Source inspection around `sendAsync()` shows that it logs background notification failures through `exceptionally(...)`.

This code does not consume the password-login response. With the existing handling of unrelated exceptions preserved, no modification or dedicated regression test is currently expected for this component. I therefore treat it as a likely false positive from historical exploration and do not assign it an outward ripple level.

**Possible DIS**

- **External API clients**: An external application or script may depend on the old authentication error text. Changing that body to JSON could require changes in the client, even though HTTP 401 remains unchanged.
- **Reverse proxy or error-handling middleware**: A deployed reverse proxy or error-handling middleware may replace a 401 response body with its own error page or remove the `WWW-Authenticate: TOTP` header. This could prevent clients from receiving the expected JSON response or recognizing the TOTP challenge. Deployment configuration outside the repository may be missed by the initial CIS.

### B5. Effort, risk and tool reflection

**Estimated change size**

- **Modify or create: 5 production/specification components.**
  - <u>Modify</u> `ResourceErrorHandler`, `SessionResource` and `openapi.yaml`
  - <u>Create</u> the proposed `AuthErrorException` and `AuthErrorResponse`.
- **Create 2 focused test classes:** `ResourceErrorHandlerTest` and `SessionResourceTest`, covering the response contract and login branch behavior.
- **Active dependent components to check: 4.** `ApiResourceConfig`, `LoginPage.jsx`, `WebServer` and `McpApiInvoker`.
- **Candidate excluded after inspection:** `McpToolRegistry`, because it does not consume the changed POST response definition. `NotificationManager` is also excluded as a historical co-change lead without a relevant dependent relationship.
- **Supporting regression conditions:** both stack-trace setting values, existing login/TOTP decisions and logging interactions. These checks use `Config`, `Keys`, `LoginService`, `CodeRequiredException` and `LogAction`; those providers are not counted as outward-dependent components.

**Risk: Medium**

I take the risk as medium because the change affects authentication responses and a shared error handler used by multiple API endpoints. 

An incorrect implementation could change unrelated error responses or remove the TOTP challenge header. The proposed change is limited to two authentication errors and requires no database schema change.

**Tool reflection**

- **`jdeps`**
  - **Strength:** Identifies class dependencies, such as `ApiResourceConfig` referencing `ResourceErrorHandler`.
  - **Limitation:** Reports class-level references rather than method-level behavior. The direction must be checked: dependencies used by the SIS are not automatically dependents affected by changing the SIS. It also cannot directly identify a JavaScript client consuming a Java endpoint's response.

- **Co-change analysis by Git history**
  - **Strength:** Explains earlier changes, including the stack-trace setting and exception unwrapping.
  - **Limitation:** Files changed together may be unrelated to the current CR, as illustrated by the notification candidate above.
- **`git grep`**
  - **Strength:** Finds references and their file locations quickly, helping trace the registration and API-configuration paths.
  - **Limitation:** Matches text rather than behavior, so surrounding code must be inspected.
