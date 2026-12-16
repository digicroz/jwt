# @digicroz/jwt

Typed JWT helpers for Node.js, built on [jsonwebtoken](https://github.com/auth0/node-jsonwebtoken). They return a result instead of throwing.

[![npm version](https://img.shields.io/npm/v/@digicroz/jwt.svg)](https://www.npmjs.com/package/@digicroz/jwt)
[![MIT License](https://img.shields.io/badge/License-MIT-green.svg)](https://opensource.org/licenses/MIT)

- **No thrown errors**: every call returns `{ status: "success", result }` or `{ status: "error", error: { code, message } }`.
- **HS256 only by default**: a token signed with another algorithm is rejected unless you allow it.
- **Checked payloads**: pass a schema (zod, for example) and the payload is validated, not just cast.

## Installation

```bash
npm install @digicroz/jwt
```

## Usage

### Sign

```typescript
import { jwtSign } from "@digicroz/jwt"

const res = await jwtSign({
  payload: { userId: "123", role: "admin" },
  secret,
  options: { expiresIn: "1h", issuer: "my-app" },
})

if (res.status === "success") {
  console.log(res.result) // the token
}
```

### Verify

```typescript
import { jwtVerify } from "@digicroz/jwt"
import { z } from "zod"

const res = await jwtVerify({
  token,
  secret,
  options: { issuer: "my-app" },
  schema: z.object({ userId: z.string(), role: z.string() }),
})

if (res.status === "success") {
  console.log(res.result.userId) // string, checked at runtime
} else {
  console.error(res.error.code, res.error.message)
}
```

- `schema` is optional and can be any object with a zod-style `safeParse`. The result is what the schema returns, so zod drops claims it does not list, such as `exp`.
- Without a schema you can write `jwtVerify<MyPayload>({ ... })`, but that is only a cast.
- The issuer and audience are checked only when you pass `issuer` and `audience`.

To accept another algorithm, name it:

```typescript
await jwtVerify({ token, secret: publicKey, options: { algorithms: ["RS256"] } })
```

### Decode

```typescript
import { jwtDecode } from "@digicroz/jwt"

const res = jwtDecode({ token })
```

This does **not** check the signature. Never trust the result for authentication.

## Options

`options` takes the [jsonwebtoken](https://github.com/auth0/node-jsonwebtoken#usage) options of the matching call. `jwtVerify` also accepts `debug: true`, which logs why a token was rejected.

## Error codes

`JwtErrorType` holds the codes:

| Member                | Value             | When                                                                                    |
| --------------------- | ----------------- | --------------------------------------------------------------------------------------- |
| `INVALID_TOKEN`       | `invalid_token`   | Empty token, bad signature, wrong algorithm or claim, not valid yet, or schema mismatch |
| `EXPIRED_TOKEN`       | `expired_token`   | The token has expired                                                                   |
| `MALFORMED_TOKEN`     | `malformed_token` | The text is not a JWT                                                                   |
| `INVALID_SECRET`      | `invalid_secret`  | The secret is empty, or not a string or Buffer                                          |
| `SIGNING_FAILED`      | `sign_failed`     | The token could not be signed                                                           |
| `VERIFICATION_FAILED` | `verify_failed`   | Any other failure while verifying                                                       |

## Upgrading from 1.0.x

`jwtVerify` used to accept any algorithm that fits the secret. If you sign with anything other than HS256, pass `algorithms` when verifying.

## Development

```bash
npm test
npm run test:coverage
npm run build
```

## License

MIT © [Adarsh Hatkar](https://github.com/AdarshHatkar)
