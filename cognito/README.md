# @wilsoon/auth-provider-cognito

The [Amazon Cognito](https://aws.amazon.com/cognito/) user pool provider profile for [`@wilsoon/auth-core`](https://www.npmjs.com/package/@wilsoon/auth-core) 3.2 and later. It reads user pool groups into `roles`, verifies access tokens by their `client_id`, keeps usernames, IAM roles and federated identities, builds pool issuers, and builds hosted UI logout URLs.

```sh
pnpm add @wilsoon/auth-core @wilsoon/auth-provider-cognito
```

```ts
import { createAuthClient } from '@wilsoon/auth-core';
import { cognito, cognitoAudience, cognitoIssuer } from '@wilsoon/auth-provider-cognito';

const client = createAuthClient({
  issuer: cognitoIssuer('eu-west-1_AbC123'),
  clientId: process.env.COGNITO_CLIENT_ID,
  clientSecret: process.env.COGNITO_CLIENT_SECRET,
  redirectUri: 'https://app.example.com/callback',
  apiAudience: cognitoAudience(process.env.COGNITO_CLIENT_ID),
  profile: cognito()
});

const logout = await client.cognito.logoutUrl('https://app.example.com/');
```

Use `createAuthClient` so that `client.cognito` is typed. Don't annotate the config as `AuthConfig`: that widens `profile` and loses the name.

## Access tokens

Cognito access tokens name their app client in `client_id` and carry no `aud` claim. The profile reads `client_id` as the audience, but only for a token whose `token_use` is `access`. Pin it with `cognitoAudience(clientId)`, which gives `cognito:client_id:<clientId>`.

The prefix matters. An ID token's `aud` is the bare client ID, so pinning that would let ID tokens pass as access tokens. The profile refuses to start if `apiAudience` is the bare client ID.

With the audience pinned, `verifyAccessToken()` works for resource servers, `verifyMachineToken()` works for `client_credentials` tokens, and `resolveSession()` adds the session access token's groups.

## What the profile sets

|               |                                                                                                                       |
| ------------- | --------------------------------------------------------------------------------------------------------------------- |
| `roles`       | Group names from `cognito:groups`. Turn this off with `cognito({ groupsAsRoles: false })`                             |
| Extra fields  | `groups`, `username` (`cognito:username`), `iamRoles` (`cognito:roles`), `preferredIamRole` and `identityProvider` (from `identities`, for federated users) |
| Audience      | `cognito:client_id:<client_id>` for access tokens, through `cognitoAudience()`                                        |
| Storage names | Core's defaults (`oidc_*`)                                                                                            |

A federated user also lands in a group Cognito creates for their provider, such as `eu-west-1_AbC123_Google`. It shows up in `roles` like any other group.

A client made with `createAuthClient` returns these fields, typed, from `verifyIdToken()`, `resolveSession()` and `handleCallback()`. To annotate your own functions, use the exported `CognitoUser` type.

## Extensions (`client.cognito`)

- **`region`** and **`userPoolId`**: read from the issuer.
- **`logoutUrl(logoutUri)`**: the hosted UI's `/logout` URL. Cognito advertises no `end_session_endpoint`, so core's `getLogoutUrl()` can't be used. The domain comes from the advertised authorization endpoint, or set it with `cognito({ domain: 'https://auth.example.com' })`.

## Setting up Cognito

1. **Give the pool a domain.** A Cognito domain or a custom domain is needed for the hosted UI (managed login), which serves the authorize, token and logout endpoints.
2. **App client.** Turn on the authorization code grant with the `openid` scope, and add your callback and sign-out URLs.
3. **Groups.** Create groups in the user pool and add users. They appear in both tokens as `cognito:groups`.

## Testing

`pnpm test` runs the unit suite against a fake user pool, with tokens shaped like Cognito's.

`pnpm test:integration` runs against a real user pool when these variables are set, and is skipped otherwise:

| Variable                | Value                                                                           |
| ----------------------- | ------------------------------------------------------------------------------- |
| `COGNITO_USER_POOL_ID`  | The user pool ID, e.g. `eu-west-1_AbC123`                                       |
| `COGNITO_CLIENT_ID`     | A test app client with **ALLOW_USER_PASSWORD_AUTH** turned on                   |
| `COGNITO_CLIENT_SECRET` | Optional, only if that app client has a secret                                  |
| `COGNITO_USERNAME`      | A confirmed test user                                                           |
| `COGNITO_PASSWORD`      | That user's password                                                            |

User pools are free for up to 10,000 monthly active users on AWS. Never turn on `USER_PASSWORD_AUTH` for a production app client.

## License

MIT
