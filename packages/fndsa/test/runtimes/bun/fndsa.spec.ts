import { assertEquals } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

describe("Bun", () => {
  describe("GET /fndsa512", () => {
    it("should return ok", async () => {
      const res = await fetch("http://localhost:3004/fndsa512");
      assertEquals("ok", await res.text());
    });
  });

  describe("GET /fndsa1024", () => {
    it("should return ok", async () => {
      const res = await fetch("http://localhost:3004/fndsa1024");
      assertEquals("ok", await res.text());
    });
  });
});
