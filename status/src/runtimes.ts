/**
 * The runtimes which are probed, and how the probe is run on each of them.
 */

import { execFile, spawn } from "node:child_process";
import type { ChildProcess } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import type { IncomingMessage, Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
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

/**
 * The browsers which Playwright does not drive. Each is started without a
 * window on a page which posts the result to the server (public/post.html),
 * with a directory of its own for its settings and data, so that it runs
 * with its defaults.
 */
const POSTING_BROWSERS = {
  servo: {
    name: "Servo",
    command: "servoshell",
    args: (dir: string) => [
      "--headless",
      "--temporary-storage",
      `--config-dir=${dir}`,
    ],
  },
  ladybird: {
    name: "Ladybird",
    command: "ladybird",
    // "manual": it neither takes a screenshot nor exits by itself.
    args: (dir: string) => ["--headless=manual", `--profile-path=${dir}`],
  },
} as const;

/** What post.html posts: the result, or the message of an error. */
interface Posted {
  result?: ProbeResult;
  error?: string;
}

/**
 * Those who wait for a browser to post, by the query of the URL which it
 * was started on.
 */
type Waiting = Map<string, (posted: Posted) => void>;

/** How long a runtime may take. */
const TIMEOUT_MS = 600_000;
/** How long a result may be, in bytes. */
const MAX_RESULT = 1 << 24;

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
      { timeout: TIMEOUT_MS, maxBuffer: MAX_RESULT },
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

/** Reads what a browser posted. */
async function readPosted(req: IncomingMessage): Promise<Posted> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req as AsyncIterable<Buffer>) {
    size += chunk.length;
    if (size > MAX_RESULT) throw new Error("The result is too long.");
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString()) as Posted;
}

/**
 * Serves the page, for the browsers, and takes what the ones in `waiting`
 * post.
 */
function serve(waiting: Waiting): Promise<Server> {
  const server = createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://localhost");
    if (req.method === "POST") {
      // The path of the URL as it is: `normalize` is for the files, and
      // gives the separators of the system.
      const resolve = url.pathname === "/posted"
        ? waiting.get(url.search)
        : undefined;
      if (typeof resolve !== "function") {
        res.writeHead(404).end();
        return;
      }
      readPosted(req).then((posted) => {
        res.writeHead(204).end();
        return posted;
      }, (e: unknown): Posted => {
        res.writeHead(400).end();
        return { error: e instanceof Error ? e.message : String(e) };
      }).then(resolve);
      return;
    }
    const path = normalize(url.pathname);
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

/** Ends a browser, with the processes which it started. */
function end(child: ChildProcess): void {
  if (child.pid === undefined) return;
  try {
    // Its process group.
    process.kill(-child.pid, "SIGKILL");
  } catch {
    child.kill("SIGKILL");
  }
}

/** Probes a browser which posts the result to the server. */
async function runPosting(
  id: keyof typeof POSTING_BROWSERS,
  origin: string,
  waiting: Waiting,
): Promise<ProbeResult> {
  const { name, command, args } = POSTING_BROWSERS[id];
  const dir = await mkdtemp(join(tmpdir(), `webpqc-status-${id}-`));
  const query = `?${randomUUID()}`;
  // In a process group of its own, as a browser starts other processes.
  const child = spawn(
    command,
    [...args(dir), `${origin}/post.html${query}`],
    { detached: true, stdio: ["ignore", "ignore", "pipe"] },
  );
  // The end of what it says, which is shown only if it fails.
  let said = "";
  child.stderr!.on("data", (chunk: Buffer) => {
    said = (said + chunk.toString()).slice(-4096);
  });
  let timer: NodeJS.Timeout | undefined;
  try {
    const posted = await new Promise<Posted>((resolve, reject) => {
      waiting.set(query, resolve);
      child.on("error", reject);
      child.on("exit", (code, signal) => {
        reject(new Error(`${command} exited: ${code ?? signal}`));
      });
      timer = setTimeout(() => {
        reject(new Error(`${command} did not post a result in time`));
      }, TIMEOUT_MS);
    });
    const result = posted.result;
    if (result === undefined) {
      throw new Error(posted.error ?? `${command} posted no result`);
    }
    // The version is in the user agent, e.g. "Servo/0.8.0".
    const version = new RegExp(`${name}/(\\S+)`).exec(
      result.runtime.userAgent ?? "",
    );
    result.runtime = { name, version: version?.[1] ?? "" };
    return result;
  } catch (e: unknown) {
    process.stderr.write(said);
    throw e;
  } finally {
    clearTimeout(timer);
    waiting.delete(query);
    end(child);
    // The processes may still write to it while they end.
    await rm(dir, {
      recursive: true,
      force: true,
      maxRetries: 10,
      retryDelay: 100,
    });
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
  const waiting: Waiting = new Map();
  const origin = async () => {
    server ??= serve(waiting);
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
      ...(Object.keys(POSTING_BROWSERS) as (keyof typeof POSTING_BROWSERS)[])
        .map((id) => ({
          id,
          run: async () => runPosting(id, await origin(), waiting),
        })),
    ],
    close: () => void server?.then((s) => s.close()),
  };
}
