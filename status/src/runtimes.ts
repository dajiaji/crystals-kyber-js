/**
 * The runtimes which are probed, and how the probe is run on each of them.
 */

import { execFile, spawn } from "node:child_process";
import { readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import { extname, join, normalize } from "node:path";

import { CLI, WORKER } from "./build.ts";
import { DIST, SITE, TOOL_ROOT } from "./paths.ts";
import type { ProbeResult } from "./probe.ts";

/** A runtime to probe. */
export interface Target {
  /** The key of the result, e.g. `node-26` and `chromium`. */
  id: string;
  run(): Promise<ProbeResult>;
}

const BROWSERS = {
  chromium: "Chromium",
  firefox: "Firefox",
  webkit: "WebKit",
} as const;

const CONTENT_TYPES: Record<string, string> = {
  ".html": "text/html",
  ".js": "text/javascript",
  ".json": "application/json",
};

/** Runs the bundle of cli.ts with a command-line runtime. */
function runCli(command: string, args: string[]): Promise<ProbeResult> {
  return new Promise((resolve, reject) => {
    execFile(
      command,
      [...args, CLI],
      { timeout: 600_000, maxBuffer: 1 << 24 },
      (error, stdout) => {
        if (error) return reject(error);
        try {
          resolve(JSON.parse(stdout) as ProbeResult);
        } catch (e: unknown) {
          reject(e);
        }
      },
    );
  });
}

/** Serves the page, for the browsers. */
function serve(): Promise<Server> {
  const server = createServer((req, res) => {
    const path = normalize(
      new URL(req.url ?? "/", "http://localhost").pathname,
    );
    const file = join(SITE, path === "/" ? "index.html" : path);
    if (!file.startsWith(SITE)) {
      res.writeHead(404).end();
      return;
    }
    readFile(file).then((body) => {
      res.writeHead(200, {
        "content-type": CONTENT_TYPES[extname(file)] ??
          "application/octet-stream",
      });
      res.end(body);
    }, () => res.writeHead(404).end());
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve(server));
  });
}

async function runBrowser(
  name: keyof typeof BROWSERS,
  origin: string,
): Promise<ProbeResult> {
  const playwright = await import("playwright");
  const browser = await playwright[name].launch();
  try {
    const page = await browser.newPage();
    await page.goto(`${origin}/blank.html`);
    const result = await page.evaluate(async () => {
      // The module specifier is relative to the page, not to this file.
      const specifier = "./probe.js";
      const { runProbe } = await import(specifier) as {
        runProbe(): Promise<ProbeResult>;
      };
      return await runProbe();
    });
    result.runtime = { name: BROWSERS[name], version: browser.version() };
    return result;
  } finally {
    await browser.close();
  }
}

async function packageVersion(name: string): Promise<string> {
  const path = join(TOOL_ROOT, "node_modules", name, "package.json");
  const pkg = JSON.parse(await readFile(path, "utf8")) as { version: string };
  return pkg.version;
}

/** Runs the bundle of worker.ts on workerd, the runtime of Cloudflare Workers. */
async function runWorkerd(flags: string[]): Promise<ProbeResult> {
  const version = await packageVersion("workerd");
  const bin = join(TOOL_ROOT, "node_modules", ".bin", "workerd");
  // The date of the workerd release: 1.20261201.1 -> 2026-12-01.
  const date = version.replace(/^\d+\.(\d{4})(\d{2})(\d{2})\..*$/, "$1-$2-$3");
  // Next to the bundle, as the module is embedded relative to it.
  const config = join(DIST, "workerd.capnp");
  await writeFile(
    config,
    `using Workerd = import "/workerd/workerd.capnp";
const config :Workerd.Config = (
  services = [(name = "main", worker = .worker)],
  sockets = [(name = "http", address = "127.0.0.1:0", http = (), service = "main")],
);
const worker :Workerd.Worker = (
  modules = [(name = "${WORKER}", esModule = embed "${WORKER}")],
  compatibilityDate = "${date}",
  compatibilityFlags = [${flags.map((f) => `"${f}"`).join(", ")}],
);
`,
  );
  // workerd reports the port which it listens on to the file descriptor 3.
  const child = spawn(bin, ["serve", config, "--control-fd=3"], {
    stdio: ["ignore", "inherit", "inherit", "pipe"],
  });
  try {
    const port = await new Promise<number>((resolve, reject) => {
      let buffer = "";
      child.stdio[3]!.on("data", (chunk: Buffer) => {
        buffer += chunk.toString();
        for (const line of buffer.split("\n").slice(0, -1)) {
          const event = JSON.parse(line) as { event: string; port: number };
          if (event.event === "listen") resolve(event.port);
        }
      });
      child.on("error", reject);
      child.on("exit", (code) => reject(new Error(`workerd exited: ${code}`)));
    });
    const res = await fetch(`http://127.0.0.1:${port}/`);
    const result = await res.json() as ProbeResult;
    result.runtime = {
      name: "Cloudflare Workers",
      version: `workerd ${version}`,
    };
    if (flags.length > 0) result.runtime.flags = flags;
    return result;
  } finally {
    child.kill();
    await rm(config, { force: true });
  }
}

/**
 * The runtimes, in the order in which they are probed. `close` stops the
 * server for the browsers, if a browser was probed.
 */
export function targets(): { targets: Target[]; close(): void } {
  let server: Promise<Server> | undefined;
  const origin = async () => {
    server ??= serve();
    const { port } = (await server).address() as AddressInfo;
    return `http://127.0.0.1:${port}`;
  };
  const major = process.versions.node.split(".")[0];
  return {
    targets: [
      // The Node.js which runs this tool.
      { id: `node-${major}`, run: () => runCli(process.execPath, []) },
      { id: "deno", run: () => runCli("deno", ["run"]) },
      { id: "bun", run: () => runCli("bun", []) },
      { id: "llrt", run: () => runCli("llrt", []) },
      { id: "workerd", run: () => runWorkerd([]) },
      // The modern algorithms are behind a compatibility flag.
      {
        id: "workerd-flag",
        run: () => runWorkerd(["webcrypto_modern_algorithms"]),
      },
      ...(Object.keys(BROWSERS) as (keyof typeof BROWSERS)[]).map((name) => ({
        id: name,
        run: async () => runBrowser(name, await origin()),
      })),
    ],
    close: () => void server?.then((s) => s.close()),
  };
}
