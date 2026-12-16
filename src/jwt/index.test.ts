import jwt from "jsonwebtoken"
import { describe, expect, it } from "vitest"

import { JwtErrorType, type JwtPayload } from "../types/jwt.types.js"
import { jwtDecode, jwtSign, jwtVerify } from "./index.js"

const secret = "a-test-secret-of-at-least-32-characters"
const payload = { userId: "user-123", role: "admin" }

const sign = async (
  options?: Parameters<typeof jwtSign>[0]["options"],
  body: JwtPayload = payload,
) => {
  const res = await jwtSign({ payload: body, secret, options })
  if (res.status === "error") throw new Error(res.error.message)
  return res.result
}

const error = (code: JwtErrorType) => ({ status: "error", error: { code } })

const encode = (value: object) =>
  Buffer.from(JSON.stringify(value)).toString("base64url")

const unsignedToken = `${encode({ alg: "none", typ: "JWT" })}.${encode(payload)}.`

describe("jwtSign", () => {
  it("signs with HS256 by default and applies the options", async () => {
    const token = await sign({ expiresIn: "1h", issuer: "app", subject: "s" })
    const decoded = jwt.verify(token, secret, { complete: true })
    expect(decoded.header.alg).toBe("HS256")
    expect(decoded.payload).toMatchObject({ ...payload, iss: "app", sub: "s" })
  })

  it("rejects a payload that is not an object", async () => {
    const res = await jwtSign({ payload: null as never, secret })
    expect(res).toMatchObject(error(JwtErrorType.INVALID_TOKEN))
  })

  it("rejects a missing secret", async () => {
    for (const bad of ["", null as never]) {
      expect(await jwtSign({ payload, secret: bad })).toMatchObject(
        error(JwtErrorType.INVALID_SECRET),
      )
    }
  })

  it("returns an error instead of throwing when signing fails", async () => {
    const res = await jwtSign({
      payload,
      secret,
      options: { algorithm: "RS256" },
    })
    expect(res).toMatchObject(error(JwtErrorType.SIGNING_FAILED))
  })
})

describe("jwtVerify", () => {
  it("returns the payload of a valid token", async () => {
    const res = await jwtVerify({ token: await sign(), secret })
    expect(res).toMatchObject({ status: "success", result: payload })
  })

  it("accepts a Buffer secret", async () => {
    const res = await jwtVerify({
      token: await sign(),
      secret: Buffer.from(secret),
    })
    expect(res.status).toBe("success")
  })

  it("rejects a wrong secret and a changed payload", async () => {
    const token = await sign()
    const [header, , signature] = token.split(".")
    const forged = `${header}.${encode({ role: "owner" })}.${signature}`
    expect(await jwtVerify({ token, secret: "wrong" })).toMatchObject(
      error(JwtErrorType.INVALID_TOKEN),
    )
    expect(await jwtVerify({ token: forged, secret })).toMatchObject(
      error(JwtErrorType.INVALID_TOKEN),
    )
  })

  it("accepts only HS256 unless told otherwise", async () => {
    const token = await sign({ algorithm: "HS512" })
    const rejected = error(JwtErrorType.INVALID_TOKEN)

    expect(await jwtVerify({ token, secret })).toMatchObject(rejected)
    expect(
      await jwtVerify({ token, secret, options: { algorithms: undefined } }),
    ).toMatchObject(rejected)
    expect(
      await jwtVerify({ token, secret, options: { algorithms: ["HS512"] } }),
    ).toMatchObject({ status: "success" })
  })

  it("rejects an unsigned token", async () => {
    expect(await jwtVerify({ token: unsignedToken, secret })).toMatchObject(
      error(JwtErrorType.INVALID_TOKEN),
    )
  })

  it("reports an expired token, unless expiry is ignored", async () => {
    const token = await sign({ expiresIn: "-1h" })
    expect(await jwtVerify({ token, secret })).toMatchObject(
      error(JwtErrorType.EXPIRED_TOKEN),
    )
    expect(
      await jwtVerify({ token, secret, options: { ignoreExpiration: true } }),
    ).toMatchObject({ status: "success" })
  })

  it("rejects a token that is not valid yet", async () => {
    const token = await sign({ notBefore: "1h" })
    expect(await jwtVerify({ token, secret })).toMatchObject(
      error(JwtErrorType.INVALID_TOKEN),
    )
  })

  it("checks the issuer", async () => {
    const token = await sign({ issuer: "app" })
    expect(
      await jwtVerify({ token, secret, options: { issuer: "app" } }),
    ).toMatchObject({ status: "success" })
    expect(
      await jwtVerify({ token, secret, options: { issuer: "other" } }),
    ).toMatchObject(error(JwtErrorType.INVALID_TOKEN))
  })

  it("rejects empty, missing and malformed tokens", async () => {
    for (const token of ["", null as never]) {
      expect(await jwtVerify({ token, secret })).toMatchObject(
        error(JwtErrorType.INVALID_TOKEN),
      )
    }
    for (const token of ["invalid.token.here", "a.b.c.d"]) {
      expect(await jwtVerify({ token, secret })).toMatchObject(
        error(JwtErrorType.MALFORMED_TOKEN),
      )
    }
  })

  it("rejects a missing secret", async () => {
    expect(
      await jwtVerify({ token: await sign(), secret: null as never }),
    ).toMatchObject(error(JwtErrorType.INVALID_SECRET))
  })

  it("rejects a payload that is not an object", async () => {
    const token = jwt.sign(JSON.stringify("text"), secret)
    expect(await jwtVerify({ token, secret })).toMatchObject(
      error(JwtErrorType.INVALID_TOKEN),
    )
  })
})

describe("jwtVerify with a schema", () => {
  const schema = {
    safeParse: (value: unknown) => {
      const { userId } = value as { userId?: unknown }
      return typeof userId === "string"
        ? { success: true as const, data: { userId } }
        : { success: false as const }
    },
  }

  it("returns what the schema returns, typed by it", async () => {
    const res = await jwtVerify({ token: await sign(), secret, schema })
    expect(res).toMatchObject({ status: "success" })
    if (res.status === "success") {
      const userId: string = res.result.userId
      expect(res.result).toEqual({ userId })
    }
  })

  it("rejects a payload that does not match", async () => {
    const token = await sign({}, { userId: 1 })
    expect(await jwtVerify({ token, secret, schema })).toMatchObject(
      error(JwtErrorType.INVALID_TOKEN),
    )
  })
})

describe("jwtDecode", () => {
  it("returns the payload without checking the signature", () => {
    expect(jwtDecode({ token: unsignedToken })).toMatchObject({
      status: "success",
      result: payload,
    })
  })

  it("rejects empty and malformed tokens", () => {
    expect(jwtDecode({ token: "" })).toMatchObject(
      error(JwtErrorType.INVALID_TOKEN),
    )
    expect(jwtDecode({ token: "a.b.c.d" })).toMatchObject(
      error(JwtErrorType.MALFORMED_TOKEN),
    )
  })

  it("rejects a payload that is not an object", () => {
    const token = jwt.sign(JSON.stringify("text"), secret)
    expect(jwtDecode({ token })).toMatchObject(
      error(JwtErrorType.INVALID_TOKEN),
    )
  })
})
