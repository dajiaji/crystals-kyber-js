import { SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";

describe("Cloudflare Workers", () => {
  describe("GET /fndsa512", () => {
    it("should return ok", async () => {
      const res = await SELF.fetch("https://example.com/fndsa512");
      expect(res.status).toBe(200);
      expect(await res.text()).toBe("ok");
    });
  });

  describe("GET /fndsa1024", () => {
    it("should return ok", async () => {
      const res = await SELF.fetch("https://example.com/fndsa1024");
      expect(res.status).toBe(200);
      expect(await res.text()).toBe("ok");
    });
  });

  describe("GET /unknown", () => {
    it("should return 404", async () => {
      const res = await SELF.fetch("https://example.com/unknown");
      expect(res.status).toBe(404);
    });
  });
});
