/** Probes Cloudflare Workers (workerd), which responds with the result. */

import { runProbe } from "./runner.ts";

export default {
  async fetch(): Promise<Response> {
    return Response.json(await runProbe());
  },
};
