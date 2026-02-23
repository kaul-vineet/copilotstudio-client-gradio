# Delegated User Flow In Copilot Studio

## Solution Details

### The S2S Limitation and Why User-Delegated Auth Is Required

Microsoft Copilot Studio does not currently support Service-to-Service (S2S) authentication — meaning a backend application cannot call the Copilot Studio API using its own identity (client credentials / application permissions). This is an architectural constraint of the Power Platform Direct Line channel that Copilot Studio exposes: every API call must be made on behalf of a signed-in user, using a **delegated permission token** scoped to that user's identity.

> [!Important]
> S2S support for Copilot Studio is under active development by Microsoft. An ETA will be communicated once available. Until then, any integration must involve a user-interactive login step to bootstrap the token.

This constraint has a direct architectural implication: unattended / fully automated service-to-service integrations are not possible today. The solution described here addresses this by establishing a secure, persistent token lifecycle that minimises the frequency of interactive logins — ideally reducing it to a one-time event per machine.

---

### Authentication Architecture

#### 1. Identity and Permission Model

The solution registers a **Public Client (Native) Application** in Microsoft Entra ID. This registration type is specifically designed for scenarios where a client application runs on a user's device and cannot safely hold a client secret — the application identity is public by design.

The application is granted the **delegated permission** `CopilotStudio.Copilots.Invoke` on the Power Platform API. This permission:

- Is **delegated** — it acts on behalf of the signed-in user, not the application itself.
- Is **scoped** — it grants only the ability to invoke Copilot Studio agents, nothing else.
- Requires the user and the Copilot Studio environment to be in the **same Entra ID tenant**.

The token audience is `https://api.powerplatform.com/.default`, meaning the issued access token is valid only for Power Platform API endpoints.

#### 2. Interactive Login — The Bootstrap Step

On first run (or after token expiry with no valid refresh token), the application triggers the **MSAL Authorization Code with PKCE flow** via `acquire_token_interactive`. This:

1. Opens the system browser and redirects to the Microsoft identity platform login page.
2. The user authenticates with their organisational credentials (MFA included if enforced by tenant policy).
3. The identity platform issues an **access token** (short-lived, ~1 hour) and a **refresh token** (long-lived, up to 90 days with continuous use).
4. Both tokens are returned to the application in memory and immediately persisted securely (described below).

This interactive step is a one-time event per device per user, after which all subsequent runs use the stored tokens silently.

---

### Secure Token Storage

#### The Problem with Plaintext Storage

Storing tokens in a plaintext file (such as the original `.local_token_cache.json`) exposes the access token and — critically — the long-lived refresh token to any process or user that can read the file. A stolen refresh token can be used to obtain new access tokens until it is revoked.

#### The Hybrid Encryption Approach

This solution uses a two-layer approach that keeps tokens encrypted at rest while avoiding the Windows Credential Manager size limit (~2,560 bytes), which JWT access tokens routinely exceed:

```
┌──────────────────────────────────────┐     ┌──────────────────────────────────────┐
│         OS Keyring (Secure)          │     │       .token_store.bin (Disk)        │
│                                      │     │                                      │
│  Service: copilotstudio-client       │     │  Fernet-encrypted binary blob        │
│  Key:     token-enc-key              │     │  containing:                         │
│  Value:   <44-byte Fernet key>       │────▶│    - access_token                    │
│                                      │     │    - refresh_token                   │
│  (Protected by OS credential store)  │     │    - expires_at                      │
└──────────────────────────────────────┘     │    - app_client_id (binding)         │
                                             │    - tenant_id (binding)             │
                                             └──────────────────────────────────────┘
```

**Layer 1 — Encryption Key in OS Keyring:**
A 256-bit [Fernet](https://cryptography.io/en/latest/fernet/) symmetric key is generated on first run and stored in the OS-native credential store (Windows Credential Manager on Windows, Keychain on macOS, libsecret on Linux). The key is only 44 bytes (base64-encoded), well within platform limits. The OS credential store is:
- Protected by the user's login session — other OS users cannot read it.
- On Windows, encrypted using DPAPI (Data Protection API) tied to the user account.

**Layer 2 — Encrypted Token File on Disk:**
The access token, refresh token, expiry timestamp, and binding identifiers are serialised to JSON and encrypted using the Fernet key. Fernet provides:
- AES-128-CBC encryption with PKCS7 padding.
- HMAC-SHA256 authentication — the ciphertext cannot be tampered with undetected.
- A random IV per encryption operation — encrypting the same plaintext twice produces different ciphertext.

**Binding Verification:**
The stored data includes `app_client_id` and `tenant_id`. On load, these are verified to match the running application's configuration. A token store generated by one app registration cannot be loaded by another, preventing token transplant attacks.

**Result:** Without the Fernet key from the OS keyring, the `.token_store.bin` file is cryptographically opaque — it cannot be decrypted even if the file is exfiltrated from the machine.

---

### Token Lifecycle and Refresh Strategy

The solution implements a proactive refresh strategy to avoid interactive logins while keeping the presented token fresh.

```
acquire_token() called
        │
        ▼
┌───────────────────────┐
│ Load from token store │
│ (decrypt + verify)    │
└──────────┬────────────┘
           │
     ┌─────▼──────┐
     │ Token found?│
     └─────┬──────┘
           │ Yes
           ▼
  time_remaining > 1 hour?
     │ Yes              │ No
     ▼                  ▼
Return cached     Refresh token present?
token (no            │ Yes              │ No
network call)        ▼                  ▼
              acquire_token_by_    MSAL silent auth
              refresh_token()      (from MSAL cache)
              Save new tokens           │ Fails
              Return access token       ▼
                                  Interactive login
                                  Save new tokens
                                  Return access token
```

**Key design decisions:**

| Decision | Rationale |
|---|---|
| Refresh when < 1 hour remaining (not on expiry) | Provides a generous buffer — if the refresh call itself fails, the existing token is still valid for up to an hour, giving time for retry or manual intervention |
| Fernet key generated once and reused | Avoids re-encrypting the token store on every run; the key itself never changes unless explicitly rotated |
| Binding to `app_client_id` + `tenant_id` | Ensures tokens from one environment cannot be used in another, even on the same machine |
| Fallback chain: store → MSAL cache → interactive | Maximises silent operation; interactive login is the last resort |
| MSAL `LocalTokenCache` retained alongside | MSAL's own cache handles the `acquire_token_silent` path, which may use its own internal refresh logic for the silent fallback step |

#### Token Acquisition Decision Table

The `acquire_token` function implements the following decision flow at runtime:

| Condition | Action |
|---|---|
| Encrypted store found, `time_remaining > 3600s` | Return cached token directly — no network call |
| Encrypted store found, `time_remaining ≤ 3600s`, refresh token present | Call `acquire_token_by_refresh_token`, save new tokens to store, return access token |
| Refresh fails or no refresh token available | Fall through to MSAL silent auth using cached accounts |
| No MSAL cached accounts | Trigger interactive browser login |
| Any successful auth | Encrypt and save full response (access token, refresh token, `expires_at`) to token store |

Tokens are bound in the encrypted store by `<client_id>@<tenant_id>` under the keyring service name `copilotstudio-client`.

---

### Security Posture Summary

| Threat | Mitigation |
|---|---|
| Token file stolen from disk | File is AES-128-CBC encrypted; useless without the Fernet key |
| Fernet key stolen from keyring | Requires OS-level access (DPAPI / Keychain) — equivalent to full account compromise |
| Token transplant (token from app A used in app B) | Binding fields in encrypted payload are verified on load |
| Long-lived refresh token abuse | Stored encrypted; refresh tokens are rotated on each use (Microsoft identity platform rolling refresh) |
| Plaintext exposure in memory | Tokens exist in memory only during the active Python process; not logged or written to stdout |

> [!Note]
> This solution does not protect against threats on a fully compromised machine (e.g. malware running as the same OS user). That threat model requires hardware-backed key protection (TPM / HSM), which is beyond the scope of this sample.

---

## Prerequisite

To set up this sample, you will need the following:

1. [Python](https://www.python.org/) version 3.9 or higher
2. An Agent Created in Microsoft Copilot Studio or access to an existing Agent.
3. Ability to Create an Application Identity in Azure for a Public Client/Native App Registration Or access to an existing Public Client/Native App registration with the `CopilotStudio.Copilots.Invoke` API Permission assigned.

## Prerequisites

- [Python](https://www.python.org/) version 3.9 or higher
- [dev tunnel](https://learn.microsoft.com/azure/developer/dev-tunnels/get-started?tabs=windows) (for local development)
- An Agent created in Microsoft CopilotStudio or access to an existing Agent.
- Ability to create an Application Identity in Azure for a public client/native App Registration or access to an existing one with the `CopilotStudio.Copilots.Invoke` API persmission assigned.

## Authentication

The CopilotStudio Client requires a User Token to operate. For this sample, we are using a user interactive flow to get the user token for the application ID created above. Other flows are allowed.

> [!Important]
> The token is cached in the user machine in `.local_token_cache.json`

## Create an Agent in Copilot Studio

1. Create an Agent in [Copilot Studio](https://copilotstudio.microsoft.com)
    1. Publish your newly created Copilot
    2. Goto Settings => Advanced => Metadata and copy the following values, You will need them later:
        1. Schema name
        2. Environment Id

## Create an Application Registration in Entra ID

This step will require permissions to create application identities in your Azure tenant. For this sample, you will create a Native Client Application Identity, which does not have secrets.

1. Open https://portal.azure.com
2. Navigate to Entra Id
3. Create a new App Registration in Entra ID
    1. Provide a Name
    2. Choose "Accounts in this organization directory only"
    3. In the "Select a Platform" list, Choose "Public Client/native (mobile & desktop)
    4. In the Redirect URI url box, type in `http://localhost` (**note: use HTTP, not HTTPS**)
    5. Then click register.
4. In your newly created application
    1. On the Overview page, Note down for use later when configuring the example application:
        1. The Application (client) ID
        2. The Directory (tenant) ID
    2. Go to API Permissions in `Manage` section
    3. Click Add Permission
        1. In the side panel that appears, Click the tab `API's my organization uses`
        2. Search for `Power Platform API`.
            1. *If you do not see `Power Platform API` see the note at the bottom of this section.*
        3. In the *Delegated permissions* list, choose `CopilotStudio` and Check `CopilotStudio.Copilots.Invoke`
        4. Click `Add Permissions`
    4. (Optional) Click `Grant Admin consent for copilotsdk`

> [!TIP]
> If you do not see `Power Platform API` in the list of API's your organization uses, you need to add the Power Platform API to your tenant. To do that, goto [Power Platform API Authentication](https://learn.microsoft.com/power-platform/admin/programmability-authentication-v2#step-2-configure-api-permissions) and follow the instructions on Step 2 to add the Power Platform Admin API to your Tenant

## Instructions - Configure the Example Application

With the above information, you can now run the client `CopilostStudioClient` sample.

1. Open the `env.TEMPLATE` file and rename it to `.env`.
2. Configure the values based on what was recorded during the setup phase.

```bash
  COPILOTSTUDIOAGENT__ENVIRONMENTID="" # Environment ID of environment with the CopilotStudio App.
  COPILOTSTUDIOAGENT__SCHEMANAME="" # Schema Name of the Copilot to use
  COPILOTSTUDIOAGENT__TENANTID="" # Tenant ID of the App Registration used to login, this should be in the same tenant as the Copilot.
  COPILOTSTUDIOAGENT__AGENTAPPID="" # App ID of the App Registration used to login, this should be in the same tenant as the CopilotStudio environment.
```

3. After installing the dependencies with `pip install -r requirements.txt`, run the CopilotStudioClient sample using

```sh
python -m src.main
```

This should challenge you to login and connect to the Copilot Studio Hosted agent, allowing you to communicate via a console interface.

## Contact

[Vineet Kaul](mailto:vineetkaul@microsoft.com)
