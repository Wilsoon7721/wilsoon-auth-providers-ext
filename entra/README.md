# @wilsoon/auth-provider-entra

The [Microsoft Entra ID](https://learn.microsoft.com/entra/identity-platform/) (formerly Azure AD) provider profile for [`@wilsoon/auth-core`](https://www.npmjs.com/package/@wilsoon/auth-core) 3.2 and later. It reads app roles into `roles`, keeps groups and object IDs, recognises app-only tokens, and supports single- and multi-tenant apps.

```sh
pnpm add @wilsoon/auth-core @wilsoon/auth-provider-entra
```

```ts
import { createAuthClient } from '@wilsoon/auth-core';
import { entra, entraIssuer } from '@wilsoon/auth-provider-entra';

const client = createAuthClient({
  issuer: entraIssuer(process.env.ENTRA_TENANT_ID),
  clientId: process.env.ENTRA_CLIENT_ID,
  clientSecret: process.env.ENTRA_CLIENT_SECRET,
  redirectUri: 'https://app.example.com/callback',
  apiAudience: process.env.ENTRA_API_CLIENT_ID,
  scope: ['openid', 'profile', 'email', 'offline_access', `api://${process.env.ENTRA_API_CLIENT_ID}/Files.Read`],
  profile: entra()
});
```

Use `createAuthClient` so that `client.entra` is typed. Don't annotate the config as `AuthConfig`: that widens `profile` and loses the name.

## What the profile sets

|                |                                                                                                                                          |
| -------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| `roles`        | App roles from `roles`. Add directory roles (`wids`) with `entra({ directoryRoles: true })`                                              |
| Extra fields   | `objectId` (`oid`), `tenantId` (`tid`), `groups`, `groupsOverage`, `directoryRoleIds` (`wids`) and `username` (`preferred_username`)     |
| Client ID      | `azp` in v2.0 tokens, `appid` in v1.0 ones, so `resolveSession()` adds the session access token's roles                                  |
| Scopes         | Core reads Entra's `scp` into `claims.scopes`, so `requiredScopes` works                                                                    |
| Machine tokens | The optional `idtyp: "app"` claim when present. Otherwise an app-only token has no `scp`, and its `sub` is its service principal's `oid` |
| Storage names  | Core's defaults (`oidc_*`)                                                                                                               |

Join users across apps on `objectId`, not `id`. Entra's `sub` is different in every app registration, while `oid` is the same everywhere in the tenant. `username` is whatever the user signs in with and isn't verified, so never authorize on it.

A client made with `createAuthClient` returns these fields, typed, from `verifyIdToken()`, `resolveSession()` and `handleCallback()`. To annotate your own functions, use the exported `EntraUser` type.

## Groups overage

When a user is in too many groups to fit in a token, Entra leaves `groups` out and points to Microsoft Graph instead. The profile then sets `groupsOverage: true` with an empty `groups`. Fetch the full list from Graph's `/me/memberOf` or `/users/{oid}/memberOf`, or switch the app to emit only the groups assigned to it.

## Multi-tenant apps

A multi-tenant app signs users in from other organizations' tenants, and each user's tokens carry their own tenant's issuer. Build the issuer from `organizations`, `common` or `consumers`, and say which tenants to accept:

```ts
const client = createAuthClient({
  issuer: entraIssuer('organizations'),
  clientId,
  profile: entra({ multiTenant: { tenants: [contosoTenantId, fabrikamTenantId] } })
});
```

The profile accepts a token only when its `iss` is exactly the issuer of its own `tid`, and that tenant is on the list. `multiTenant: true` accepts every tenant, which suits a public app but means anyone with a Microsoft work account can sign in, so check `user.tenantId` before trusting a user with anything. For a sovereign cloud, pass the same host to `entra({ authority })` as to `entraIssuer()`. The profile refuses `multiTenant` with a single tenant's issuer, and a multi-tenant issuer without it.

`client.entra.tenantId` is `null` for a multi-tenant client, and `client.entra.multiTenant` says which kind it is.

## Setting up Entra ID

1. **Use your tenant ID.** `entraIssuer()` needs the directory (tenant) ID GUID. A domain name gives an issuer that doesn't match the tokens. For a multi-tenant app, see below.
2. **Ask for v2.0 access tokens.** In your API's app registration manifest, set `api.requestedAccessTokenVersion` to `2`. Otherwise Entra issues v1.0 tokens, whose issuer is `https://sts.windows.net/<tenant>/`, and they fail the issuer check.
3. **Pin the audience.** A v2.0 access token's `aud` is the API's application (client) ID, not its `api://` URI. Set that as `apiAudience`.
4. **Only verify tokens issued for your own API.** Tokens for Microsoft Graph are meant for Graph alone, and your app can't verify them.
5. **Roles and groups.** Define app roles on the API registration and assign them to users, groups or apps. For groups, add a groups claim under **Token configuration**.

Logout uses the tenant's `end_session_endpoint` through `client.getLogoutUrl(idToken, postLogoutRedirectUri)`. Register the URI as a front-channel or redirect URI on the app.

## Testing

`pnpm test` runs the unit suite against a fake tenant, with tokens shaped like Entra's v2.0 tokens.

`pnpm test:integration` runs against a real tenant when these variables are set, and is skipped otherwise:

| Variable              | Value                                                                                     |
| --------------------- | ----------------------------------------------------------------------------------------- |
| `ENTRA_TENANT_ID`     | Directory (tenant) ID                                                                     |
| `ENTRA_CLIENT_ID`     | A client app registration with a client secret, granted an application permission on the API |
| `ENTRA_CLIENT_SECRET` | That app's secret                                                                         |
| `ENTRA_API_CLIENT_ID` | The API app registration's client ID, with v2.0 access tokens (may be the same app)             |

A free Azure account includes an Entra ID tenant.

## License

MIT
