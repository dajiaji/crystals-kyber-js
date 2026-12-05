import { SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";

describe("Cloudflare Workers", () => {
  for (const path of ["/mldsa", "/mlkem", "/slhdsa", "/jws"]) {
    describe(`GET ${path}`, () => {
      it("should return ok", async () => {
        const res = await SELF.fetch(`https://example.com${path}`);
        expect(res.status).toBe(200);
        expect(await res.text()).toBe("ok");
      });
    });
  }

  describe("GET /unknown", () => {
    it("should return 404", async () => {
      const res = await SELF.fetch("https://example.com/unknown");
      expect(res.status).toBe(404);
    });
  });
});
