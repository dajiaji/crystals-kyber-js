import { SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";

// Signing takes seconds with the "s" parameter sets.
const TIMEOUT = 120000;

describe("Cloudflare Workers", () => {
  for (const set of ["128s", "128f", "192s", "192f", "256s", "256f"]) {
    describe(`GET /shake${set}`, () => {
      it("should return ok", async () => {
        const res = await SELF.fetch(`https://example.com/shake${set}`);
        expect(res.status).toBe(200);
        expect(await res.text()).toBe("ok");
      }, TIMEOUT);
    });
  }

  describe("GET /unknown", () => {
    it("should return 404", async () => {
      const res = await SELF.fetch("https://example.com/unknown");
      expect(res.status).toBe(404);
    });
  });
});
