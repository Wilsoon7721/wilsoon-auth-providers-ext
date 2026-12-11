# @wilsoon/auth-provider-okta

The [Okta](https://developer.okta.com) provider profile for [`@wilsoon/auth-core`](https://www.npmjs.com/package/@wilsoon/auth-core) 3.2 and later. It reads groups into `roles`, reads the client from Okta's `cid`, recognises service app tokens, and builds authorization server issuers.

```sh
pnpm add @wilsoon/auth-core @wilsoon/auth-provider-okta
```

```ts
import { createAuthClient } from '@wilsoon/auth-core';
import { okta, oktaIssuer } from '@wilsoon/auth-provider-okta';

const client = createAuthClient({
  issuer: oktaIssuer('acme.okta.com'), // https://acme.okta.com/oauth2/default
  clientId: process.env.OKTA_CLIENT_ID,
  clientSecret: process.env.OKTA_CLIENT_SECRET,
  redirectUri: 'https://app.example.com/callback',
  apiAudience: 'api://default',
  scope: ['openid', 'profile', 'email', 'groups', 'offline_access'],
  profile: okta()
});
```

Use `createAuthClient` so that `client.okta` is typed. Don't annotate the config as `AuthConfig`: that widens `profile` and loses the name.

## What the profile sets

|                |                                                                                                                          |
| -------------- | ------------------------------------------------------------------------------------------------------------------------ |
| `roles`        | Group names from `groups`, without Okta's built-in `Everyone`. Turn this off with `okta({ groupsAsRoles: false })`       |
| Extra fields   | `userId` (the `00u…` ID: `uid` in access tokens, `sub` in ID tokens), `groups` and `username` (`preferred_username`)      |
| Client ID      | `cid`, which Okta uses instead of `client_id` or `azp`                                                                    |
| User ID        | `uid`, so `resolveSession()` matches the access token to its user even though its `sub` is the login                     |
| Scopes         | Core reads Okta's `scp` into `claims.scopes`, so `requiredScopes` works                                                    |
| Machine tokens | A service app token: `sub` equals `cid` and there's no `uid`                                                              |
| Storage names  | Core's defaults (`oidc_*`)                                                                                                |

### Options

```ts
okta({
  groupsAsRoles: true, // add group names to `roles` (default true)
  ignoreGroups: ['Everyone'] // groups left out of `roles` (default ["Everyone"]); they stay in `groups`
});
```

A client made with `createAuthClient` returns these fields, typed, from `verifyIdToken()`, `resolveSession()` and `handleCallback()`. To annotate your own functions, use the exported `OktaUser` type.

## Extensions (`client.okta`)

- **`orgUrl`**: the Okta org, e.g. `https://acme.okta.com`.
- **`authorizationServerId`**: the custom authorization server's ID, or `null` for the org authorization server.

## Setting up Okta

1. **Use a custom authorization server.** The org authorization server (`oktaIssuer(domain, null)`) signs users in, but its access tokens are only for Okta's own APIs, and the profile warns when you use it. Every org has one custom server called `default`, whose audience is `api://default`.
2. **Add a groups claim.** In the authorization server's **Claims**, add a `groups` claim with a filter such as "Matches regex `.*`". Add it to the access token for your API and for sessions, and to the ID token (set to **Always**) if you verify ID tokens on their own.

3. **Pin the audience.** Set `apiAudience` to the authorization server's audience (`api://default` for the default server).

Logout uses the authorization server's `end_session_endpoint` through `client.getLogoutUrl(idToken, postLogoutRedirectUri)`. Add the URI under the app's **Sign-out redirect URIs**.

## Testing

`pnpm test` runs the unit suite against a fake authorization server, with tokens shaped like Okta's.

`pnpm test:integration` runs against a real Okta org when these variables are set, and is skipped otherwise:

| Variable                    | Value                                                                        |
| --------------------------- | ---------------------------------------------------------------------------- |
| `OKTA_DOMAIN`               | Your org's domain, e.g. `integrator-1234567.okta.com`                        |
| `OKTA_CLIENT_ID`            | An OIDC app with the **Resource Owner Password** grant                       |
| `OKTA_CLIENT_SECRET`        | That app's secret, if it has one                                             |
| `OKTA_USERNAME`             | A test user assigned to the app, with no MFA                                 |
| `OKTA_PASSWORD`             | That user's password                                                         |
| `OKTA_SCOPE`                | Optional: a custom scope, to also test `client_credentials` (paid orgs only) |
| `OKTA_AUTHORIZATION_SERVER` | Optional, default `default`                                                  |
| `OKTA_AUDIENCE`             | Optional, default `api://default`                                            |

The authorization server's access policy must allow the Resource Owner Password grant for the app. Use a test app only.

## License

MIT
