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
| **CIS** (Candidate Impact Set)       | Components estimated to need modification or regression testing after dependency analysis, including the SIS. | SIS plus related components such as `LoginService`, `CodeRequiredException`, API registration, stack-trace configuration and frontend login page. |
| **AIS** (Actual Impact Set)          | Components confirmed to be affected after implementation and verification. | It would include the components actually modified or confirmed when this CR is implemented. |
| **FPIS** (False Positive Impact Set) | Components included as candidates but later confirmed to be unaffected by the change. | Possible candidates include background notification code found through historical co-change with the shared error handler |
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
- ``SessionResource`
- `ApiResourceConfig` 
- `SecurityRequestFilter`

After compilation, I use `jdeps` to inspect their class dependencies.

![](C:\Users\passi\AppData\Roaming\Typora\typora-user-images\image-20261210180744054.png)

The output shows that `ApiResourceConfig` depends on `ResourceErrorHandler`. Reading the source confirms that it registers the error handler. This identifies a component that depends directly on a SIS item.

Also, the output shows that `ResourceErrorHandler` depends on `Config` and `Keys`, while `SessionResource` depends on `CodeRequiredException`, `LoginService` and `LogAction`. 

These results guide further source inspection and help identify regression test candidates for configuration, TOTP handling, authentication and failed-login logging. But `jdeps` reports class references, so it can include references used by other methods outside this CR. 

#### Tool 2: Git history and co-change analysis

I select `ResourceErrorHandler.java` for Git history analysis as it is part of my SIS and controls <u>how exceptions become HTTP error responses</u>. It is shared by multiple API endpoints and its history may reveal related components that need further inspection for this CR.

**1. Find relevant commits**

`git log --oneline -10 -- src/main/java/org/traccar/api/ResourceErrorHandler.java`

![image-20261210183358103](C:\Users\passi\AppData\Roaming\Typora\typora-user-images\image-20261210183358103.png)

I selected `6e8f85734 Add option to disable API stack traces` because its title relates to API stack traces, which directly relates to the requirement to hide internal details. I also selected `e79703ce3 Add notificator async methods` to investigate why an asynchronous notification change required changes to the shared error handler.

**2. Inspect the configuration co-change**

`git show --name-only 6e8f85734`

The file list shows that `ResourceErrorHandler.java` and `Keys.java` changed together. I then checked the diff:

`git show 6e8f85734`

![image-20261210183542384](C:\Users\passi\AppData\Roaming\Typora\typora-user-images\image-20261210183542384.png)

`Keys.java` introduced `WEB_SHOW_STACK_TRACES`. `ResourceErrorHandler` reads this setting to choose between a stack trace and an exception message. This confirms a configuration dependency.

![image-20261210183830914](C:\Users\passi\AppData\Roaming\Typora\typora-user-images\image-20261210183830914.png)

For my CR, supported authentication errors must return safe JSON whether this setting is true or false. I therefore include `Keys.java` as a retest-only candidate. No change to the configuration definition is currently expected.

**3. Inspect the asynchronous-error co-change**

```powershell
git show --name-only e79703ce3
```

![image-20261210183927962](C:\Users\passi\AppData\Roaming\Typora\typora-user-images\image-20261210183927962.png)

This commit changed `ResourceErrorHandler` together with `NotificationResource`, `NotificationManager` and `Notificator`. I checked the mapper diff:

```powershell
git show e79703ce3 -- src/main/java/org/traccar/api/ResourceErrorHandler.java
```

![image-20261210183952002](C:\Users\passi\AppData\Roaming\Typora\typora-user-images\image-20261210183952002.png)

The diff added exception unwrapping for `CompletionException` and `ExecutionException`. This allows the mapper to inspect the original exception inside a wrapper.

For my CR, unwrapping must remain in place before identifying a supported authentication error. Regression tests should cover wrapped authentication errors and preserve existing handling of unrelated wrapped exceptions.

The notification files are candidates for further inspection. Co-change alone does not prove that they need modification.

#### Tool 3: Source search with `git grep`

I use source search to find components that use the API configuration associated with the shared error handler.

Commands:

`git grep -n -F "ApiResourceConfig.create" -- src/main/java`

`git grep -n -F "ResourceErrorHandler.class" -- src/main/java`

![image-20261210183145057](C:\Users\passi\AppData\Roaming\Typora\typora-user-images\image-20261210183145057.png)

The first search found calls to `ApiResourceConfig.create()` in `WebServer.java:184` and `McpApiInvoker.java:48`. The second found `ResourceErrorHandler.class` in `ApiResourceConfig.java:37`. Reading the surrounding code confirms that `ApiResourceConfig` registers the error handler.

This identifies a two-level dependency path from the SIS outward: `ResourceErrorHandler` -> `ApiResourceConfig` -> `WebServer` / `McpApiInvoker`. Here, the arrows show outward impact tracing: the later component depends on the earlier one.

These components are regression-test candidates because they use the configuration containing the shared mapper. 

### B3. Build the CIS with ripple levels

| Component                                 | Dependency type                                    | Ripple level | How found                                                    | Action |
| ----------------------------------------- | -------------------------------------------------- | ------------ | ------------------------------------------------------------ | ------ |
| `api/ResourceErrorHandler.java`           | -                                                  | 0            | Inspected how exceptions become HTTP responses               | Modify |
| `api/resource/SessionResource.java`       | -                                                  | 0            | Traced the invalid-credentials and TOTP branches in `POST /api/session` | Modify |
| `api/AuthErrorException.java`             | Exception                                          | 0            | Compared the two error branches and proposed a dedicated exception carrying the error code and safe message | Create |
| `api/AuthErrorResponse.java`              | Data                                               | 0            | Derived from the required JSON fields: `code` and `message`  | Create |
| `/session` POST of `openapi.yaml`         | API contract                                       | 0            | Inspected the current 401 response definition                | Modify |
| `api/ApiResourceConfig.java`              | Configuration / registration: registers the mapper | 1            | `jdeps`, `git grep` and source inspection                    | Retest |
| `config/Config.java`                      | Configuration: supplies the mapper's setting       | 1            | `jdeps` and the mapper constructor                           | Retest |
| `config/Keys.java`                        | Configuration: defines `WEB_SHOW_STACK_TRACES`     | 1            | `jdeps` and commit `6e8f85734`                               | Retest |
| `api/security/CodeRequiredException.java` | Exception flow: caught by the session endpoint     | 1            | `jdeps` and the TOTP catch block                             | Retest |
| `api/security/LoginService.java`          | Call: used by the session endpoint                 | 1            | `jdeps` and `SessionResource.add()`                          | Retest |
| `helper/LogAction.java`                   | Call: records failed login attempts                | 1            | `jdeps` and the invalid-credentials branch                   | Retest |
| `traccar-web/src/login/LoginPage.jsx`     | Data: consumes the login response                  | 1            | Inspected the pinned frontend source; it checks HTTP 401 and the TOTP header | Retest |
| `database/NotificationManager.java`       | Co-change                                          | 1            | Changed together in commit `e79703ce3`                       | Retest |
| `web/WebServer.java`                      | Call: creates the API configuration                | 2            | `git grep` and the call to `ApiResourceConfig.create()`      | Retest |
| `web/McpApiInvoker.java`                  | Call: creates the same API configuration           | 2            | `git grep` and source inspection                             | Retest |

**Ripple Graph**

![image-20261210235356614](C:\Users\passi\AppData\Roaming\Typora\typora-user-images\image-20261210235356614.png)

### B4. Check the estimate

**Manual trace: `ResourceErrorHandler` (SIS) -> `ApiResourceConfig` (level 1) -> `WebServer` (level 2)**

1. `ResourceErrorHandler`
   At `api/ResourceErrorHandler.java:30`, the class implements `ExceptionMapper<Exception>`. Its `toResponse()` method at line 44 converts exceptions into HTTP responses.
2. `ApiResourceConfig`
   At `api/ApiResourceConfig.java:32–37`, `create()` registers `ResourceErrorHandler.class` through `registerClasses(...)`. This connects the mapper to the API configuration.
3. `WebServer`
   At `web/WebServer.java:184–189`, `WebServer` calls `ApiResourceConfig.create()` and uses the returned configuration to install the Jersey servlet at `/api/*`.

Manual trace confirms the registration and call relationships identified in B2: <u>A change to the mapper can affect error responses served through this API configuration.</u> 

**Likely false positive: `NotificationManager`**

`NotificationManager` entered the CIS because it changed together with the mapper in commit `e79703ce3`. But after I read`database/NotificationManager.java`  from Line 138 to Line 149 that shows it sends background notifications through `sendAsync()` and logs failures through `exceptionally(...)`.

This code does not consume the password-login response. With the existing handling of unrelated exceptions preserved, no modification or dedicated regression test is currently expected for this component. So I treat it as a likely false positive and remove it from the active retest estimate. 

**Possible DIS**

- **External API clients**: An external application or script may depend on the old authentication error text. Changing that body to JSON could require changes in the client, even though HTTP 401 remains unchanged.
- **Reverse proxy or error-handling middleware**: A deployed reverse proxy or error-handling middleware may replace a 401 response body with its own error page or remove the `WWW-Authenticate: TOTP` header. This could prevent clients from receiving the expected JSON response or recognizing the TOTP challenge. Deployment configuration outside the repository may be missed by the initial CIS.

### B5. Effort, risk and tool reflection

**Estimated change size**

- **Modify or create: 5 components.**
  - <u>Modify</u> `ResourceErrorHandler`, `SessionResource` and `openapi.yaml`
  - <u>Create</u> the proposed `AuthErrorException` and `AuthErrorResponse`.
- **Retest only: 9 components.** `ApiResourceConfig`, `Config`, `Keys`, `CodeRequiredException`, `LoginService`, `LogAction`, `LoginPage.jsx`, `WebServer` and `McpApiInvoker`.

**Risk: Medium**

I take the risk as medium because the change affects authentication responses and a shared error handler used by multiple API endpoints. 

An incorrect implementation could change unrelated error responses or remove the TOTP challenge header. The proposed change is limited to two authentication errors and requires no database schema change.

**Tool reflection**

- **`jdeps`**
  - **Strength:** Identifies class dependencies, such as `ApiResourceConfig` referencing `ResourceErrorHandler`.
  - **Limitation:** Reports class-level references rather than method-level behavior, so results may include dependencies outside this CR.

- **Co-change analysis by Git history**
  - **Strength:** Explains earlier changes, including the stack-trace setting and exception unwrapping.
  - **Limitation:** Files changed together may be unrelated to the current CR, as illustrated by the notification candidate above.
- **`git grep`**
  - **Strength:** Finds references and their file locations quickly, helping trace the registration and API-configuration paths.
  - **Limitation:** Matches text rather than behavior, so surrounding code must be inspected.