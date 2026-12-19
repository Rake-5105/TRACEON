# Phase 06 local provider setup

Start with one dedicated Gmail test account containing a harmless unread message. The local owner login and the provider's consent screen are separate. Enter passwords only in the relevant local prompt or provider sign-in page. Put client secrets and IMAP secret files in the protected local directory.

## Start the local platform

Use PowerShell 7 from the repository root. If the project's base environment is missing, run `.\scripts\setup-dev.ps1` first. Start Docker Desktop and run the following commands.

```powershell
.\scripts\phase06.ps1 -Action install
docker compose up -d postgres redis
.\scripts\phase06.ps1 -Action migrate
.\scripts\phase06.ps1 -Action init -Owner local-owner
```

The last command is a one-time interactive setup. Choose a local owner password of at least 14 characters. The script creates `%LOCALAPPDATA%\EmailThreatPlatform-Phase06` with restricted Windows permissions and stores an Argon2id hash. Its `connectors.json` starts with every provider disabled. New local sessions default to two hours. You can optionally set `owner_session_minutes` between 30 and 240 in this file. The page displays the expiry time. Local sign-in expiry leaves saved Gmail credentials encrypted in PostgreSQL. Open the config for local editing with:

```powershell
notepad.exe (.\scripts\phase06.ps1 -Action config)
```

Preserve the generated `owners` entry and the separate `vault.key`. The key enables authenticated decryption of OAuth access and refresh credentials, including the MSAL cache. Keeping the key separate from PostgreSQL does not protect against a compromised local administrator. Disconnect before intentionally retiring the old key. Preserve recovery access to it if you need to decrypt existing token records.

After configuring a provider, run the host API and frontend in separate PowerShell windows. Restart the host API after a private configuration change.

```powershell
.\scripts\phase06.ps1 -Action api
```

```powershell
.\scripts\phase06.ps1 -Action frontend
```

In the browser open **http://localhost:5174**. The Phase 06 frontend maps same-origin API calls to the host API at port 8001. PostgreSQL and Redis are reached through their existing loopback ports 5433 and 6380. Their Docker-internal addresses remain `postgres:5432` and `redis:6379`. The ordinary Compose API and frontend can keep their ports 8000 and 5173. Use the same hostname `localhost` for the browser and registered redirects so the owner cookie is available to the callback. No public tunnel is needed.

```powershell
.\scripts\phase06.ps1 -Action health
.\scripts\phase06.ps1 -Action tests
.\scripts\phase06.ps1 -Action integration
```

For shutdown press Ctrl+C in the two host windows. Leave the shared local Compose services running if another project window is using them. To stop the project's Compose services without removing volumes, use `.\scripts\stop-dev.ps1`.

## Gmail and Google Workspace

1. In the Google Cloud console, select or create a project you own. Open **APIs & Services → Library**, find **Gmail API**, and enable it.
2. In **Google Auth Platform**, configure the app name, support email, and audience. For a personal Gmail test account choose **External** and keep the app in **Testing**. In **Audience → Test users**, add the dedicated account. For an eligible Workspace internal app, check administrator policy. Under **Data Access**, configure read-only Gmail access. The consent request uses `https://www.googleapis.com/auth/gmail.readonly` and `openid`. [Google consent screen setup](https://developers.google.com/workspace/guides/configure-oauth-consent) · [Gmail scope reference](https://developers.google.com/workspace/gmail/api/auth/scopes)
3. Under **Clients → Create client**, choose **Web application**. Add this exact **Authorized redirect URI** without a trailing slash. [Google credential setup](https://developers.google.com/workspace/guides/create-credentials)

   ```text
   http://localhost:8001/api/v1/mailboxes/oauth/gmail/callback
   ```

4. In the protected local JSON, replace the `gmail` value `null` with an object that has `client_id` and `client_secret` from that Web application client. Leave the rest of the generated JSON intact and restart the Phase 06 API.
5. Sign in locally at **http://localhost:5174**, choose Gmail, confirm you are using a dedicated test mailbox, and select **Connect**. In the Google browser page select that dedicated account and review the permissions before consenting.

An External app in Testing can receive refresh tokens that expire after seven days when it requests the Gmail scope. A fresh browser consent may be necessary. Public distribution of an app using restricted Gmail scopes has additional verification requirements. [Google token expiration](https://developers.google.com/identity/protocols/oauth2#expiration) · [Gmail scope restrictions](https://developers.google.com/workspace/gmail/api/auth/scopes)

After local disconnect, use the Google Account connections page to remove the provider grant if desired. Removing a grant can affect other uses of the same OAuth client and account. [Google Account connection controls](https://support.google.com/accounts/answer/13533235)

## Outlook and Microsoft 365

1. In the Microsoft Entra admin center open **App registrations → New registration**. For Microsoft 365 choose **Accounts in this organizational directory only** and use that directory's tenant ID. For a personal Outlook mailbox choose a registration that supports personal Microsoft accounts and configure the local authority as `consumers`. The implementation accepts one organization tenant ID or `consumers` per local registration. [Entra registration guide](https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-register-app)
2. Under **Authentication**, add a **Web** platform with the exact redirect below. [Microsoft redirect URI guidance](https://learn.microsoft.com/en-us/entra/identity-platform/reply-url)

   ```text
   http://localhost:8001/api/v1/mailboxes/oauth/graph/callback
   ```

3. Under **API permissions**, add **Microsoft Graph → Delegated permissions → Mail.Read**. The connector needs only this Graph permission. MSAL includes the identity and offline access scopes needed for its browser sign-in and token cache. Your organization may require administrator consent even for a delegated app. [Authorization code flow](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow) · [Graph permission reference](https://learn.microsoft.com/en-us/graph/permissions-reference)
4. Under **Certificates & secrets**, create a short-lived development client secret. In the protected JSON replace `graph: null` with an object containing `client_id` (Application ID), `client_secret` (the secret **Value**), and `tenant` (Directory ID or `consumers`). Restart the API and choose Outlook and Microsoft 365 in the browser.

Local disconnect erases the application's active cache. Organization consent and provider sessions are managed separately. For a work account, use My Apps if the permission is user-revocable, or ask the tenant administrator. [Microsoft permission management](https://support.microsoft.com/en-us/accounts-billing/work-school/edit-or-revoke-application-permissions-in-the-my-apps-portal)

## Generic IMAP

Ask the mailbox administrator for the public IMAP hostname and which dedicated authentication method is supported. The connector uses implicit TLS on port 993 and verifies the certificate and hostname. It rejects private or non-public destinations. Named providers, private corporate hosts and local bridges need separate compatibility validation. [IMAP TLS guidance](https://www.rfc-editor.org/rfc/rfc8314.html)

Add an entry to the private JSON's `imap` object. The key, such as `test-inbox`, names the profile. Give it `owner` (for example `local-owner`), `hostname`, `account`, `mode`, and `secret_file`. For provider-supported XOAUTH2 choose `oauth_access_token` and store the short-lived access token in the referenced local file. Renew that token through the issuing provider and replace the file locally. When the provider requires an app-specific password, create one for the dedicated account and choose `app_password`. An ordinary mailbox password is outside the supported setup. The secret reference is a filename inside the protected directory, such as `imap-test.secret`. Restart the API, select Generic IMAP and the configured profile, then connect. Local disconnect blocks reads. Revoke the app password or grant with the provider if desired.

## Verify the first mailbox manually

1. In the provider's own UI, confirm the harmless test message is unread. The connector's inbox preview shows times and read state. It defaults to five entries and can show ten. If needed, send yourself a new harmless message so it appears in the preview.
2. In Mailbox Connections choose **List inbox** on the saved connection. **Connect** is unavailable while that Gmail or Graph provider is connected. Select the test message and choose **Analyse selected test message**. The experimental toggle starts off. Successful acquisition shows the provider byte count and timing without displaying the body.
3. Fetch the same selection again before it expires or you relist. Expect **Same content already recorded**. Relist and verify the message is still unread. The provider UI should show the same state.
4. To demonstrate real OAuth renewal, keep the authorized test connection and list again after the short-lived **access** token has expired. If access requires fresh consent instead, record that outcome. Fixture refresh alone cannot demonstrate a provider lifecycle.
5. Choose **Disconnect**. The local state should change immediately and the old connection should no longer accept reads. Check provider-side grant settings separately if you want revocation.

Stop if unexpected permissions appear. Keep reports to provider, time, outcome and counts. Exclude passwords, callback URLs containing a code, account identifiers and message contents.
