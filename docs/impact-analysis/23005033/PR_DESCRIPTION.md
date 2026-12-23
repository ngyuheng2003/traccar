# CR: Enforce a minimum password strength for user accounts

## Part A: Impact Analysis in the Maintenance Process

### A1. Describe and classify the CR

**CR:** When a user registers, edits their account or resets a forgotten password, Traccar must reject any password shorter than 8 characters or without a digit, and show a clear error message. 

**Classification: Perfective.**
This CR improves an existing function of the system rather than fixing a fault. Traccar's password handling already works, but it accepts any non-empty password. The change enhances the registration, user-editing and password-reset functions with a password-strength rule and a clear error message, so the system does something better than it did before.

### A2. Position impact analysis in the maintenance process

In the **IEEE 1219** maintenance process, impact analysis takes place in the **Analysis** phase.

**Input:** the change request, together with the existing system: its source code, its available documentation (such as the API description) and its change history.

**Decision it supports:** whether this CR should be approved, and how much work and risk it involves. For this CR, the analysis shows that three features set a password (registration, account editing and password reset), that login and the error screens could be affected, and that the risk is medium, so the change can be planned and tested before the Design phase.

### A3. Impact sets

| Set | Definition | What it contains for this CR |
|---|---|---|
| **SIS** (Starting Impact Set) | The first list of the parts I expect to change directly, made before the detailed analysis. | The code that sets a user's password during registration, account editing and password reset, plus a new password-rule check. |
| **CIS** (Candidate Impact Set) | The SIS and every part that the analysis says might be affected by the change. | The SIS plus related parts such as the login process, the error handling, the registration/account/reset screens and the API description. |
| **AIS** (Actual Impact Set) | The parts that really end up being changed once the CR is implemented. | Expected: the SIS, the three password screens, the API description and the English text file. |
| **FPIS** (False Positive Impact Set) | Parts the analysis flagged but that turn out not to be affected. | Features that create users without a password, such as LDAP login, single sign-on (OpenID) and shared-device links. |
| **DIS** (Discovered Impact Set) | Parts that are affected but that the analysis missed, found only later. | Possibly a second, simplified registration page that also sends a password. |

### A4. Traceability vs dependency analysis

**Traceability analysis** follows links between project documents, such as requirements, design and tests, to find which parts of the system belong to a requirement.
**Dependency analysis** follows links inside the code itself to find what else is affected when one part changes.

**For this CR I rely mainly on dependency analysis**, because Traccar has very little documentation to trace through. It has no requirements specification or design document, and there are no tests for the password-related code. The only document close to a specification is the API description (`openapi.yaml`).

---

## Part B: Performing the Impact Analysis

### B1. Starting Impact Set (SIS)

| # | Component (to change directly) | File path | How I found it |
|---|---|---|---|
| S1 | `User.setPassword()`: hashes the password as soon as it arrives, so it must keep the original text to be checked | `src/main/java/org/traccar/model/User.java:272` | Keyword search for `setPassword`, then reading the code |
| S2 | `UserResource.add()`: creating a user | `src/main/java/org/traccar/api/resource/UserResource.java:100` | Traced from the Register page to the server code that handles it |
| S3 | `BaseObjectResource.update()`: editing a user | `src/main/java/org/traccar/api/BaseObjectResource.java:103` | Traced from the User settings page to the server code that handles it |
| S4 | `PasswordResource.update()`: resetting a forgotten password | `src/main/java/org/traccar/api/resource/PasswordResource.java:75` | Traced from the Reset password page to the server code that handles it |
| S5 | `PasswordPolicy` (**new class**): holds the rule and error message used by S2–S4 | `src/main/java/org/traccar/helper/PasswordPolicy.java` | Reading the issue: one shared rule for the three features above |

### B2. Dependency analysis with tools

#### Tool 1: `jdeps` (static analysis)

![jdeps output](https://github.com/ngyuheng2003/traccar/raw/assignment_yew_jing_en/docs/impact-analysis/23005033/jdeps_output.png)

**What it shows:**
- `User` is used by **61** classes. Most of them use only the name, email or permissions, not the password, so this result is too broad and needed to be narrowed down.
- `BaseObjectResource` is extended by 4 classes, and 10 more resources extend those (groups, geofences, drivers and others). Changing `update()` therefore affects **14** classes, which all need retesting.
- `UserResource` and `PasswordResource` have **0** dependents, because the web framework calls them at run time, not other Java code.
- `Hashing` is used only by `User`, and `ResourceErrorHandler` only by `ApiResourceConfig`. `Hashing` is called by S1 rather than depending on it, so it is not part of the impact set.

#### Tool 2: `git grep` (data dependency)

![grep data dependency](https://github.com/ngyuheng2003/traccar/raw/assignment_yew_jing_en/docs/impact-analysis/23005033/git_grep_output.png)

**What it shows:**
- The password is **written** in three places: `UserResource.java:131`, `BaseObjectResource.java:125-127` and `PasswordResource.java:85`. These match S2–S4.
- The password is **read** in one place: login (`LoginService.java:136` → `User.isPasswordValid()`), so login must be retested.
- Three web pages **send** a password: `RegisterPage.jsx`, `ResetPasswordPage.jsx` and `UserPage.jsx`. Their errors are shown through `reactHelper.js`.
- Some matches are unrelated, such as `DatabaseModule.java:72`, which sets the database password.

#### Tool 3: `git log` / `git blame` (version history)

![git co-change](https://github.com/ngyuheng2003/traccar/raw/assignment_yew_jing_en/docs/impact-analysis/23005033/git_log_output.png)

**What it shows:**
- `UserResource` most often changes together with `DeviceResource` and the permissions code. It also changed with `SessionResource` (login) **21 times**, so login is added to the retest list.
- `PasswordResource` changes together with the email notification classes (`NotificatorMail`, `TextTemplateFormatter`), because of the reset email, not the password itself.
- `git blame` shows that `setPassword()` has not changed since 2015.

#### Tool 4: AI assistant (Claude Code, Claude Opus 5.5)
I used AI to help me determine which components depend on the SIS, and to assist me in reading and interpreting the output of Tools 1–3.

Prompts I used (exact text):
> 1. "my CR is to enforce minimum password strength in traccar (at least 8 chars and 1 digit). my SIS is User.setPassword, UserResource.add, BaseObjectResource.update and PasswordResource.update. what other classes depend on these?"
> 2. "ifUserResource.add throws an error for a weak password, how does the error message get shown to the user in the web app?"
> 3. "is there anything that uses the password or the user api that jdeps or grep might miss?"
> 4. "this is my jdeps output, can you explain what it means for my CR? why does UserResource have 0 dependents?" *(followed by my Tool 1 output)*
> 5. "here is my git grep and git log result. which ones are actually related to my CR and which are false positives?" *(followed by my Tool 2 and Tool 3 output)*

**How I used the answers:**
- Prompt 1 suggested `PermissionsService` and `ResourceErrorHandler`.
- Prompt 2 traced the error to `reactHelper.js` → `ErrorHandler.jsx`.
- Prompt 3 pointed to `McpToolRegistry` (which loads `openapi.yaml`) and `simple/index.html` (the DIS in B4).
- Prompts 4 and 5 helped me explain the jdeps result and separate real dependencies from false positives in the grep and git log results.


### B3. Candidate Impact Set (CIS) with ripple levels

| Component | Dependency type | Ripple level | How found | Action |
|---|---|---|---|---|
| S1–S5 (see B1) | – | 0 (SIS) | Keyword search, UI tracing | **Modify** |
| `User.isPasswordValid()` – `model/User.java:306` | data | 1 | git grep | Retest |
| `PermissionsService` – `api/security/PermissionsService.java:180` | call | 1 | AI, checked in code | Retest |
| `ResourceErrorHandler` – `api/ResourceErrorHandler.java:44` | call | 1 | AI, checked with jdeps | Retest |
| `RegisterPage.jsx` – `traccar-web/src/login/` | data | 1 | git grep | **Modify** |
| `UserPage.jsx` – `traccar-web/src/settings/` | data | 1 | git grep | **Modify** |
| `ResetPasswordPage.jsx` – `traccar-web/src/login/` | data | 1 | git grep | **Modify** |
| `ExtendedObjectResource`, `SimpleObjectResource`, `DeviceResource` | inheritance | 1 | jdeps | Retest |
| `openapi.yaml` (API description) | configuration | 1 | git grep | **Modify** |
| `SessionResource` – `api/resource/SessionResource.java` | co-change | 1 | git log | Retest |
| `LdapProvider`, `OpenIdProvider`, `ShareResource` | data | 1 | jdeps | Retest (likely false positive) |
| `NotificatorMail`, `TextTemplateFormatter` | co-change | 1 | git log | Retest (likely false positive) |
| `LoginService.login()` – `api/security/LoginService.java:136` | call | 2 | git grep | Retest |
| `reactHelper.js` → `ErrorHandler.jsx` (web error message) | data | 2 | AI, checked with git grep | Retest |
| `en.json` – `traccar-web/src/resources/l10n/` | configuration | 2 | git grep | **Modify** |
| 10 resources extending `ExtendedObjectResource` / `SimpleObjectResource` (`GroupResource`, `GeofenceResource`, `DriverResource`, …) | inheritance | 2 | jdeps | Retest |
| `McpToolRegistry` – `web/McpToolRegistry.java:44` (reads `openapi.yaml`) | configuration | 2 | AI, checked with git grep | Retest |

**Note (after review):** `Hashing` (`helper/Hashing.java`) was removed from this table. S1 calls it, but `Hashing` does not depend on S1, and the change does not alter how it is called, so it cannot be affected.

#### Ripple graph

![Ripple graph](https://github.com/ngyuheng2003/traccar/raw/assignment_yew_jing_en/docs/impact-analysis/23005033/ripple_graph.png)


### B4. Check the estimate

#### Manual trace: `RegisterPage.jsx` → S2 `UserResource.add()` → level 1 `ResourceErrorHandler` → level 2 `ErrorHandler.jsx`
1. `RegisterPage.jsx:60-63` sends the name, email and password to `POST /api/users`.
2. The framework calls **S2** `UserResource.add()` (`UserResource.java:100`), which will call the new rule (S5) and stop with an error if the password is weak.
3. **Level 1:** `ResourceErrorHandler.toResponse()` (`ResourceErrorHandler.java:44`) turns the error into an HTTP 400 reply with the message.
4. **Level 2:** in the browser, `reactHelper.js:40` passes the message to `ErrorHandler.jsx`, which shows it to the user.

#### Likely false positive
`LdapProvider`, `OpenIdProvider` and `ShareResource` appear in jdeps because they create `User` objects. Reading the code shows that none of them sets a password, because these users log in through another system or are temporary share users. The new rule never runs for them.

#### Possible missed item (DIS)
`traccar-web/simple/index.html` is a second, simple web page that also creates a user with a password (lines 26-33). It is plain HTML outside the main web app, so neither jdeps nor the web code search found it.

### B5. Effort, risk and tool reflection

**Size of the change:**
- **Modify: 11 components**: S1–S5, `RegisterPage.jsx`, `UserPage.jsx`, `ResetPasswordPage.jsx`, `simple/index.html`, `openapi.yaml`, `en.json`.
- **Retest only: 11 components**: `User.isPasswordValid()`, `PermissionsService`, `ResourceErrorHandler`, `LoginService`, `SessionResource`, the web error message, the 3 subclasses of `BaseObjectResource`, the 10 resources below them (one group), LDAP/OpenID/Share, the email notification classes, `McpToolRegistry`.

**Risk: Medium.** The change affects how users get into their accounts, and a mistake in the shared `BaseObjectResource.update()` would affect 14 other classes. The risk is not high because login itself is not changed, so existing users can still log in.

**Tool reflection**

| Tool | Strength | Limitation |
|---|---|---|
| **jdeps** | Finds every direct code link in the built program, such as the 14 classes that reuse `BaseObjectResource`. | Cannot see calls made by the framework at run time, so `UserResource` showed 0 dependents. |
| **git grep** | Searches every file type at once (Java, web pages, config files). | Matches text only, so it also finds unrelated names, such as the database password. |
| **git log / blame** | Shows hidden links through files that changed together, such as `SessionResource`. | Files that changed together are not always really connected, such as the email classes. |
| **AI assistant** | Helped me determine the dependencies and interpret the tool output quickly. | Its answers must be checked against the code. |
