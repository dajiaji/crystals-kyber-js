import { assertEquals } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

describe("Bun", () => {
  for (const set of ["128s", "128f", "192s", "192f", "256s", "256f"]) {
    describe(`GET /shake${set}`, () => {
      it("should return ok", async () => {
        const res = await fetch(`http://localhost:3003/shake${set}`);
        assertEquals("ok", await res.text());
      });
    });
  }
});
