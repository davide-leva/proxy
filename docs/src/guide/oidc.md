# OpenID Connect for the admin panel

OpenID Connect (OIDC) is optional and disabled by default. It signs users in to the management interface. It does not protect sites behind proxy hosts.

## Configure a provider

1. Serve the admin panel over HTTPS. Keep a working local administrator password for recovery.
2. Register a confidential web client with your identity provider. Enable Authorization Code with PKCE (S256), client authentication via `client_secret_basic`, and the `openid` and `email` scopes. Use signed ID tokens (RS256).
3. Register the exact redirect URI shown under **Settings → OpenID Connect**, for example `https://panel.example.org/login`. Use the default query response mode.
4. Enter the issuer URL from the provider's discovery document, client ID, client secret and public admin origin. The origin includes the scheme and any non-default port, with no path. Optionally enter a provider name such as Authentik to display “Sign in with Authentik” on the login screen. Enable OpenID Connect and save.
5. In a private browser window, visit that origin and select **Sign in with OpenID Connect**. Saving settings alone does not test the provider.

## Account access

Only connect a provider you trust to verify ownership of email addresses, including administrator addresses. The provider must supply an email address and a boolean `email_verified` set to true in the ID token or UserInfo response.

Create the local account first. On first sign-in the verified address must match an active local user. The app binds that user to the provider subject for this issuer and client ID. Subsequent sign-ins require the same binding and a matching verified email. Reassigning an email to another subject will fail. Local roles and any configured second factor still apply.

## Operations

- Configuration lives in the application database. Back up the database and protect the instance key file at `/data/keys.json`. If you replace the key, enter the client secret again. Changing the issuer or client ID also requires a new secret entry.
- Complete sign-in in the same browser tab within five minutes. Pending sign-ins live in backend memory. A restart or configuration change requires a fresh attempt. Multiple replicas require session affinity.
- Local password login remains available. Signing out ends the application session only. Disabling OIDC stops new OIDC sign-ins and leaves existing local sessions subject to the normal token lifetime and refresh rules.
