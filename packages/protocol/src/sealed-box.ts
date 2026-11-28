import { z } from "zod"

// A sealed box as an intake submission or an adoption upload carries it, one
// secret field per box. The context it was sealed under is the vault's to
// check when it opens the box. Kept out of seal.ts so the browser seal entry
// stays free of zod; the platform's stricter shape is platform.ts's
// SealedBoxSchema.
export const IntakeSealedBoxSchema = z.object({
  v: z.literal(1),
  epk: z.object({
    kty: z.literal("EC"),
    crv: z.literal("P-256"),
    x: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
    y: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
  }),
  iv: z.string().regex(/^[A-Za-z0-9_-]{16}$/),
  ct: z.string().regex(/^[A-Za-z0-9_-]{22,200000}$/),
})
