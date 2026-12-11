# wilsoon-auth-providers-ext

Provider profiles for [`@wilsoon/auth-core`](https://github.com/Wilsoon7721/node-oidc-kit), the standards-only OIDC client from node-oidc-kit. Core already works with any spec-compliant provider. A profile covers what each provider does differently: where it keeps roles, how it marks machine tokens, and its own endpoints.

| Package                                                 | Provider            | Status | Tested against                    |
| ------------------------------------------------------- | ------------------- | ------ | --------------------------------- |
| [`@wilsoon/auth-provider-keycloak`](keycloak/README.md) | Keycloak            | 0.1    | Keycloak 26.4 in Docker, in CI    |
| [`@wilsoon/auth-provider-entra`](entra/README.md)       | Microsoft Entra ID  | 0.1    | Fake tenant; live suite available |
| [`@wilsoon/auth-provider-okta`](okta/README.md)         | Okta                | 0.1    | Fake org; live suite available    |
| [`@wilsoon/auth-provider-auth0`](auth0/README.md)       | Auth0               | 0.1    | Fake tenant; live suite available |
| [`@wilsoon/auth-provider-cognito`](cognito/README.md)   | Amazon Cognito      | 0.1    | Fake pool; live suite available   |

A live suite runs against the real service when its credentials are set as environment variables (see each package's "Testing" section), and is skipped otherwise.

## Do I need a profile?

Not always. Without one, core still verifies tokens from any OIDC provider, and `rolesClaim` / `permissionsClaim` read roles from any claim path:

```ts
createAuthClient({ issuer, clientId, rolesClaim: 'resource_access.my-app.roles' });
```

Add a profile when you want the provider's quirks handled for you: built-in roles filtered out, service accounts recognised, issuer URLs built correctly, and the provider's own helpers typed under `client.<name>`.

## Providers without a package

**Google** needs no profile. Its ID tokens verify with plain core, and its access tokens are opaque, so there is nothing for a profile to map. Three things to know:

```ts
const client = createAuthClient({ issuer: 'https://accounts.google.com', clientId, clientSecret, redirectUri });

// A refresh token only comes with offline access, and only on first consent unless you ask again.
await client.createAuthorizeUrl({ extraParams: { access_type: 'offline', prompt: 'consent' } });

// Restrict sign-in to a Google Workspace domain by checking the verified `hd` claim, never the email suffix.
if (user.claims.hd !== 'example.com') throw new Forbidden();
```

Google has no `end_session_endpoint`, so `getLogoutUrl()` throws; clear your own session instead.

## Development

This is a pnpm workspace with one package per provider in a top-level folder. Don't add a `packageManager` field: pnpm runs standalone here, and CI sets its version in the workflows.

```sh
pnpm install
pnpm build
pnpm typecheck
pnpm lint
pnpm test               # unit suites, no network
pnpm test:integration   # suites that need a running provider
```

### Adding a provider

1. Copy `keycloak/` to `<provider>/`, rename the package to `@wilsoon/auth-provider-<provider>`, and start at auth-core's current major, e.g. `3.0.0`.
2. Only add what differs from plain OIDC. If a provider needs nothing beyond `issuer` and `rolesClaim`, document that setup in this README instead of publishing a package.
3. Write a unit suite against a fake provider that signs tokens with the provider's real claim layout, copied from its documentation or a real token.
4. Add an integration suite wherever the provider can be run or reached for free (see below), and a CI job for it if it runs in Docker.
5. Add the package to the table above.

### Testing without a provider account

| How                         | Providers                                     | What it proves                                                                                        |
| --------------------------- | --------------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| Fake provider (unit suites) | All                                           | The profile's logic, run through core's real verification with tokens shaped like the provider's      |
| Docker                      | Keycloak (in CI); Authentik and Zitadel later | Everything except browser login: discovery, signing keys, real claim shapes, service accounts, logout |
| Free developer tenant       | Okta, Microsoft Entra ID, Auth0, Amazon Cognito | The same, against the hosted service. Run locally with credentials in env vars, skipped when unset    |

An integration suite gets real tokens without a browser, through the password grant on a test-only client or the `client_credentials` grant. Never enable the password grant on a production client.

## Releasing

Each package's major version matches the auth-core major it supports; minor and patch versions move independently. Bump the `version` in each package you changed and push to `main`. The Publish workflow builds, checks and tests everything, then runs `pnpm -r publish`. That publishes each package whose version isn't on npm yet and skips the rest. `pnpm release` does the same from your machine.

Each package's first publish needs the `NPM_TOKEN` secret. After that, set up npm trusted publishing for the package and remove the token.

## License

MIT
