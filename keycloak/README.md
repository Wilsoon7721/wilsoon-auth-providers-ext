# @wilsoon/auth-provider-keycloak

The [Keycloak](https://www.keycloak.org) provider profile for [`@wilsoon/auth-core`](https://www.npmjs.com/package/@wilsoon/auth-core) 3.2 and later. It reads Keycloak's realm and client roles into `roles`, recognises service account tokens, and adds realm helpers under `client.keycloak`.

```sh
pnpm add @wilsoon/auth-core @wilsoon/auth-provider-keycloak
```

```ts
import { createAuthClient } from '@wilsoon/auth-core';
import { keycloak, keycloakIssuer } from '@wilsoon/auth-provider-keycloak';

const client = createAuthClient({
  issuer: keycloakIssuer('https://sso.example.com', 'acme'),
  clientId: 'web-app',
  clientSecret: process.env.KEYCLOAK_CLIENT_SECRET,
  redirectUri: 'https://app.example.com/callback',
  apiAudience: 'api',
  profile: keycloak()
});
```

Use `createAuthClient` so that `client.keycloak` is typed. Don't annotate the config as `AuthConfig`: that widens `profile` and loses the name.

## What the profile sets

|                |                                                                                                                                                       |
| -------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| `roles`        | Realm roles from `realm_access.roles` and the token's own client roles from `resource_access.<azp>.roles`, without `offline_access`, `uma_authorization` and `default-roles-<realm>` |
| Extra fields   | `realmRoles` and `clientRoles` (every role, unfiltered), `groups` (full paths, when a group mapper is set) and `username` (`preferred_username`) |
| Machine tokens | A service account token, which carries `client_id` (`clientId` in older releases) equal to `azp`. Keycloak's `sub` is the service account's user ID, so the RFC 9068 check alone would miss it |
| Storage names  | Core's defaults (`oidc_*`)                                                                                                                             |

A `rolesClaim` or `permissionsClaim` in your config still wins over the profile.

### Options

```ts
keycloak({
  clients: ['web-app', 'billing-api'], // whose client roles go into `roles` (default: the token's `azp`)
  realmRoles: true, // include realm roles (default true)
  keepBuiltInRoles: false, // keep offline_access, uma_authorization, default-roles-* (default false)
  prefixClientRoles: false // write client roles as `<client>:<role>` (default false)
});
```

Turn on `prefixClientRoles` when a realm role and a client role share a name, such as `admin`, and they must not mean the same thing.

A client made with `createAuthClient` returns these fields, typed, from `verifyIdToken()`, `resolveSession()` and `handleCallback()`. To annotate your own functions, use the exported `KeycloakUser` type.

## Extensions (`client.keycloak`)

- **`realm`**: the realm name, read from the issuer.
- **`accountConsoleUrl()`**: the realm's account console, where users manage their profile, password, sessions and linked accounts.

## Helpers

These read the raw claims, so they work on any verified `AuthenticatedUser` or `AccessTokenClaims` whatever the profile options. They also work on service account tokens, where core leaves `roles` empty.

```ts
import { getClientRoles, hasClientRole, hasRealmRole } from '@wilsoon/auth-provider-keycloak';

const claims = await client.verifyAccessToken(token, { allowMachineTokens: true });
if (claims.tokenUse === 'client' && hasRealmRole(claims, 'reports-reader')) return serveReport();
if (hasClientRole(claims, 'billing-api', 'invoice-admin')) return editInvoice();
```

`keycloakIssuer(baseUrl, realm)` builds `<baseUrl>/realms/<realm>`. On Keycloak 16 and older, put the `/auth` prefix in `baseUrl`.

## Setting up Keycloak

Keycloak's access tokens carry `aud: "account"` or no audience at all, and core refuses to verify an access token without the audience you pin. On the client, add an **Audience** mapper with your API's identifier (`api` above) and set the same value as `apiAudience`.

Keycloak's built-in `roles` scope puts roles only in the access token. `resolveSession()` reads them from the session's access token, so it works with the defaults, but `verifyIdToken()` on its own returns no roles. If you verify ID tokens alone, open the **realm roles** and **client roles** mappers on the `roles` client scope and turn on **Add to ID token**.

Group paths need a **Group Membership** mapper with the claim name `groups`.

Logout uses the realm's `end_session_endpoint` through `client.getLogoutUrl(idToken, postLogoutRedirectUri)`. Register the post-logout URI under the client's **Valid post logout redirect URIs**.

## Testing

`pnpm test` runs the unit suite against a fake realm. `pnpm test:integration` runs against a real Keycloak in Docker, with a realm that has a user, a service account, roles and groups already set up:

```sh
docker compose -f keycloak/test/integration/compose.yaml up -d --wait
pnpm --filter ./keycloak test:integration
docker compose -f keycloak/test/integration/compose.yaml down
```

Set `KEYCLOAK_IMAGE` to test another Keycloak version, and `KEYCLOAK_URL` if it isn't on `http://localhost:8080`.

## License

MIT
