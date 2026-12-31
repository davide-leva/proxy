# Nginx Proxy Manager with OpenID Connect

This is an **independent, unofficial fork** of Nginx Proxy Manager.

**Official repository** · [NginxProxyManager/nginx-proxy-manager](https://github.com/NginxProxyManager/nginx-proxy-manager)

## Why this fork exists

I wanted to sign in to the Nginx Proxy Manager admin panel with the same identity provider
I use for my other services. I also wanted to configure it from the panel itself, without
editing environment variables or restarting the container whenever the settings change.

This fork adds OpenID Connect (OIDC) to the admin panel and keeps account permissions
and two-factor authentication in Nginx Proxy Manager. Local password login stays available
for recovery. Applications behind your proxy hosts still handle their own authentication.

## Choose a Docker image

Both images support Linux on AMD64 and ARM64.

| Branch | Image | Backend |
| --- | --- | --- |
| [v2](https://github.com/davide-leva/proxy/tree/v2) | `ghcr.io/davide-leva/proxy:v2` | Node.js |
| [v3](https://github.com/davide-leva/proxy/tree/v3) | `ghcr.io/davide-leva/proxy:v3` | Go |

> [!IMPORTANT]
> **`latest` follows `v3`.** Use `:v2` to stay on the Node.js version.
> Before upgrading an existing installation, back up your database, `/data` and
> `/etc/letsencrypt`, then follow the [v2 to v3 upgrade guide](https://github.com/davide-leva/proxy/blob/v3/docs/src/v2-upgrade/index.md).
> Keep `/data/keys.json` so the new installation can read the stored OIDC client secret.

## Start a new installation

Save this example as `compose.yaml`. It uses v3 and binds the admin panel to localhost.

```yaml
services:
  app:
    image: ghcr.io/davide-leva/proxy:v3
    restart: unless-stopped
    ports:
      - "80:80"
      - "127.0.0.1:81:81"
      - "443:443"
    volumes:
      - ./data:/data
      - ./letsencrypt:/etc/letsencrypt
```

Run `docker compose up -d`, then open [the admin panel](http://127.0.0.1:81) on the Docker host
to complete setup. For general proxy and certificate configuration, see the
[official documentation](https://nginxproxymanager.com/).

## Enable OpenID Connect

1. Serve the admin panel over HTTPS and sign in as a local administrator.
2. Open **Settings → OpenID Connect** and enter the public URL of the admin panel.
3. Register a confidential client with your identity provider. Copy the redirect URI
   shown in the panel, for example `https://panel.example.org/login`.
4. Enter the issuer URL, client ID and client secret. Optionally set a provider name
   such as `Authentik` to display **Sign in with Authentik**.
5. Enable OpenID Connect, save and test in a private browser window before closing
   your administrator session.

Each user needs an active local account with an email address verified by the provider.
The first successful sign-in links that account to the provider identity.
See the [OIDC configuration guide](docs/src/guide/oidc.md) for provider requirements and recovery instructions.

## Keeping up with upstream

The fork checks for stable upstream release tags every six hours. When a release brings
new changes, a workflow opens a pull request against the matching branch for review.
The fork publishes its own Docker images from versioned tags.

## Credits and license

Nginx Proxy Manager was created by [Jamie Curnow](https://github.com/jc21) and is maintained
by the [upstream contributors](https://github.com/NginxProxyManager/nginx-proxy-manager/graphs/contributors).
This fork retains the original [MIT license](LICENSE).
