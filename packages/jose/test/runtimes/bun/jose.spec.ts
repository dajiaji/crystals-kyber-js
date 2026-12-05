import { assertEquals } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

describe("Bun", () => {
  for (const path of ["/mldsa", "/mlkem", "/slhdsa", "/jws"]) {
    describe(`GET ${path}`, () => {
      it("should return ok", async () => {
        const res = await fetch(`http://localhost:3005${path}`);
        assertEquals("ok", await res.text());
      });
    });
  }
});
