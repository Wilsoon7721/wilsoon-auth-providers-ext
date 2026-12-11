# @wilsoon/auth-provider-auth0

The [Auth0](https://auth0.com) provider profile for [`@wilsoon/auth-core`](https://www.npmjs.com/package/@wilsoon/auth-core) 3.2 and later. It reads RBAC permissions and namespaced roles, keeps the Organization, recognises machine-to-machine tokens, and builds `/v2/logout` URLs.

```sh
pnpm add @wilsoon/auth-core @wilsoon/auth-provider-auth0
```

```ts
import { createAuthClient } from '@wilsoon/auth-core';
import { auth0, auth0Issuer } from '@wilsoon/auth-provider-auth0';

const client = createAuthClient({
  issuer: auth0Issuer('acme.us.auth0.com'),
  clientId: process.env.AUTH0_CLIENT_ID,
  clientSecret: process.env.AUTH0_CLIENT_SECRET,
  redirectUri: 'https://app.example.com/callback',
  apiAudience: 'https://api.example.com',
  profile: auth0({ rolesClaim: 'https://example.com/roles' })
});

// Without `audience`, Auth0 issues an opaque access token that nothing can verify.
const { url } = await client.createAuthorizeUrl({ extraParams: client.auth0.authorizeParams() });
```

Use `createAuthClient` so that `client.auth0` is typed. Don't annotate the config as `AuthConfig`: that widens `profile` and loses the name.

## What the profile sets

|                |                                                                                                                      |
| -------------- | -------------------------------------------------------------------------------------------------------------------- |
| `permissions`  | The `permissions` claim, which Auth0 adds to access tokens when the API has RBAC and **Add Permissions in the Access Token** on |
| `roles`        | The exact claim named by `rolesClaim`. Empty without one, because Auth0 has no standard roles claim                  |
| Extra fields   | `organizationId` (`org_id`), `organizationName` (`org_name`) and `identityProvider` (the `sub` prefix, e.g. `google-oauth2`) |
| Machine tokens | `gty: "client-credentials"`, or a `sub` of `<azp>@clients`                                                           |
| Storage names  | Core's defaults (`oidc_*`)                                                                                           |

Auth0 requires custom claims to be namespaced URLs such as `https://example.com/roles`. Core's `rolesClaim` treats dots as path separators, so it can't address that key. Pass the claim name to the profile instead, which reads it as-is.

A client made with `createAuthClient` returns these fields, typed, from `verifyIdToken()`, `resolveSession()` and `handleCallback()`. To annotate your own functions, use the exported `Auth0User` type.

## Extensions (`client.auth0`)

- **`domain`**: the tenant or custom domain.
- **`authorizeParams({ organization })`**: `{ audience: apiAudience }`, plus `organization` when given. Pass it as `extraParams` to `createAuthorizeUrl()`. It warns when no `apiAudience` is set.
- **`logoutUrl(returnTo, { federated })`**: Auth0's `/v2/logout` URL. Tenants that turn on **RP-Initiated Logout End Session Endpoint Discovery** can use core's `getLogoutUrl()` instead.

## Setting up Auth0

1. **Create an API** under **Applications → APIs** and use its identifier as `apiAudience`. Turn on **RBAC** and **Add Permissions in the Access Token** to get `permissions`.
2. **Roles need an Action.** Auth0 doesn't put roles in tokens by itself. Add a post-login Action:

   ```js
   exports.onExecutePostLogin = async (event, api) => {
     const roles = event.authorization?.roles ?? [];
     api.idToken.setCustomClaim('https://example.com/roles', roles);
     api.accessToken.setCustomClaim('https://example.com/roles', roles);
   };
   ```
3. **Logout.** Add your return URL under the application's **Allowed Logout URLs**.

## Testing

`pnpm test` runs the unit suite against a fake tenant, with tokens shaped like Auth0's.

`pnpm test:integration` runs against a real tenant when these variables are set, and is skipped otherwise:

| Variable              | Value                                                                     |
| --------------------- | ------------------------------------------------------------------------- |
| `AUTH0_DOMAIN`        | Your tenant domain, e.g. `dev-abc123.us.auth0.com`                        |
| `AUTH0_CLIENT_ID`     | A Machine to Machine application authorized for the API                   |
| `AUTH0_CLIENT_SECRET` | That application's secret                                                 |
| `AUTH0_AUDIENCE`      | The API's identifier                                                      |

Auth0's free plan includes a tenant with machine-to-machine applications.

## License

MIT
