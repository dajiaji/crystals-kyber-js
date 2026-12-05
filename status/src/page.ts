/**
 * The script of the page (public/index.html): shows the results of the
 * probes, and probes the browser which opens the page.
 */

// Resolved to ./probe.js, the bundle which the browsers are probed with (see
// build.ts).
import { GROUPS, runProbe } from "./runner.ts";
import type { WorkerMessage } from "./probe-worker.ts";
import type {
  Feature,
  ProbeResult,
  Runtime,
  Status,
  WebpqcResult,
} from "./probe.ts";

/** A runtime which is not probed: public/reported.json. */
interface Reported {
  runtime: Runtime;
  reported: { asOf: string; url: string; note?: string };
  features: Record<string, Status>;
}

/** How the status of a column is known. */
type Kind = "you" | "probed" | "reported";

type Column =
  | [id: string, data: ProbeResult | undefined, kind: "you" | "probed"]
  | [id: string, data: Reported, kind: "reported"];

interface Columns {
  browsers: Column[];
  servers: Column[];
}

interface Row {
  label: string;
  features: string[];
}

type Lang = "en" | "ja";

/**
 * The texts of the tables. The rest of the page is in index.html. The
 * statuses are in English in both languages, as the title is.
 */
const TEXT = {
  en: {
    yes: "✓ yes",
    partial: "◐ partial",
    no: "✕ no",
    thisBrowser: "this browser",
    yourBrowser: "Your browser",
    probing: "probing…",
    asOf: (date: string) => `as of ${date}`,
    withFlag: "with the flag †",
    probeDate: "The date of the probe",
    browsers: "Browsers",
    servers: "Server runtimes",
    feature: "Feature",
    algorithm: "Algorithm",
    on: (feature: string, runtime: string, flags: string | undefined) =>
      `${feature} on ${runtime}${flags ? ` with ${flags}` : ""}`,
    reported: (date: string) => `Reported as of ${date}, not probed. `,
    source: "Source",
    supports: (value: boolean, feature: string) =>
      `! SubtleCrypto.supports() says ${value} for ${feature}.`,
    notRun: "not run ‡",
    notRunTitle: "Not run: it takes long in TypeScript",
    failed: "failed",
    native: "native",
    partlyNative: "partly native",
    works: "works",
    groups: {} as Record<string, string>,
  },
  ja: {
    yes: "✓ yes",
    partial: "◐ partial",
    no: "✕ no",
    thisBrowser: "このブラウザ",
    yourBrowser: "このブラウザ",
    probing: "調査中…",
    asOf: (date: string) => `${date} 時点`,
    withFlag: "フラグ付き †",
    probeDate: "調査日",
    browsers: "ブラウザ",
    servers: "サーバーランタイム",
    feature: "機能",
    algorithm: "アルゴリズム",
    on: (feature: string, runtime: string, flags: string | undefined) =>
      `${runtime}${flags ? `（${flags}）` : ""} での ${feature}`,
    reported: (date: string) => `${date} 時点の報告で、調査はしていません。`,
    source: "出典",
    supports: (value: boolean, feature: string) =>
      `! SubtleCrypto.supports() は ${feature} に ${value} を返しました。`,
    notRun: "not run ‡",
    notRunTitle: "未実行: TypeScript では時間がかかるため",
    failed: "failed",
    native: "native",
    partlyNative: "partly native",
    works: "works",
    groups: {
      "Hybrid KEMs": "ハイブリッド KEM",
      "Methods": "メソッド",
    } as Record<string, string>,
  },
};

/** The language of the page, which the script in index.html sets. */
function lang(): Lang {
  return document.documentElement.dataset.lang === "ja" ? "ja" : "en";
}

function t(): typeof TEXT.en {
  return TEXT[lang()];
}
const BROWSER_IDS = ["you", "chromium", "firefox", "webkit"];
const SERVER_ORDER = ["node", "deno", "bun", "workerd", "llrt"];
const WEBPQC: [group: string, names: string[]][] = [
  ["ML-KEM", ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]],
  ["ML-DSA", ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]],
  [
    "SLH-DSA",
    ["128s", "128f", "192s", "192f", "256s", "256f"].map((set) =>
      `SLH-DSA-SHAKE-${set}`
    ),
  ],
];
// The parameter sets of SLH-DSA of one hash function share a row.
const ROWS: { name: string; rows: Row[] }[] = GROUPS.map((group) => ({
  name: group.name,
  rows: group.name === "SLH-DSA"
    ? ["SHA2", "SHAKE"].map((hash) => ({
      label: `SLH-DSA-${hash}-*`,
      features: group.features.filter((f) => f.includes(`-${hash}-`)),
    }))
    : group.features.map((f) => ({ label: f, features: [f] })),
}));

function el(
  tag: string,
  attrs: Record<string, string | undefined> = {},
  ...children: (Node | string | undefined)[]
): HTMLElement {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined) continue;
    if (k === "class") node.className = v;
    else node.setAttribute(k, v);
  }
  node.append(...children.filter((c) => c !== undefined));
  return node;
}

function byId(id: string): HTMLElement {
  const node = document.getElementById(id);
  if (node === null) throw new Error(`#${id} is missing.`);
  return node;
}

async function load<T>(path: string): Promise<T | undefined> {
  try {
    const res = await fetch(path);
    return res.ok ? await res.json() as T : undefined;
  } catch {
    return undefined;
  }
}

function browserName(ua = ""): string {
  const m = /(Firefox|Edg|OPR|Chrome|Version)\/(\d+)/.exec(
    ua.replace(/Chrome\/(\d+)(?=.*(Edg|OPR)\/)/, ""),
  );
  if (!m) return t().thisBrowser;
  const names: Record<string, string> = {
    Edg: "Edge",
    OPR: "Opera",
    Version: "Safari",
  };
  return `${names[m[1]] ?? m[1]} ${m[2]}`;
}

/** The columns, in the order in which they are shown. */
function columns(
  probed: Record<string, ProbeResult>,
  quoted: Record<string, Reported>,
  you: ProbeResult | undefined,
): Columns {
  const browsers: Column[] = [["you", you, "you"]];
  for (const id of BROWSER_IDS) {
    if (probed[id]) browsers.push([id, probed[id], "probed"]);
  }
  for (const [id, data] of Object.entries(quoted)) {
    browsers.push([id, data, "reported"]);
  }
  const ids = Object.keys(probed).filter((id) => !BROWSER_IDS.includes(id));
  const rank = (id: string) => {
    const i = SERVER_ORDER.indexOf(id.split("-")[0]);
    return i < 0 ? SERVER_ORDER.length : i;
  };
  // The latest version of a runtime first.
  ids.sort((a, b) =>
    rank(a) - rank(b) || b.localeCompare(a, undefined, { numeric: true })
  );
  // workerd before workerd-flag.
  const flag = ids.indexOf("workerd-flag");
  const plain = ids.indexOf("workerd");
  if (flag >= 0 && plain > flag) {
    [ids[flag], ids[plain]] = [ids[plain], ids[flag]];
  }
  return {
    browsers,
    servers: ids.map((id): Column => [id, probed[id], "probed"]),
  };
}

function classesOf(index: number, kind: Kind): string {
  return [index === 0 ? "first" : "", kind === "you" ? "you" : ""].join(" ")
    .trim();
}

/**
 * What updates the column of the browser which opens the page, once it has
 * been probed. Only that column is updated, so that the selection and the
 * focus in the rest of the tables are kept.
 */
const onYou: (() => void)[] = [];

function headerCell(column: Column, index: number): HTMLElement {
  const [id, data, kind] = column;
  const r = data?.runtime;
  let name = r?.name ?? id;
  let sub = r?.version ?? "";
  if (kind === "you") {
    name = t().yourBrowser;
    sub = data ? browserName(r?.userAgent) : t().probing;
  } else if (kind === "reported") {
    name += "\u00a0*";
    sub = t().asOf(data.reported.asOf);
  }
  const small = el("small", {}, sub);
  if (r?.flags) {
    small.append(
      el("br"),
      el("span", { title: r.flags.join(", ") }, t().withFlag),
    );
  }
  // Each runtime has its own date: a run can probe only some of them.
  if (kind === "probed" && data) {
    small.append(
      el("br"),
      el(
        "span",
        { class: "nowrap", title: t().probeDate },
        data.probedAt.slice(0, 10),
      ),
    );
  }
  return el(
    "th",
    { scope: "col", class: classesOf(index, kind) },
    name,
    small,
  );
}

function header(table: HTMLElement, cols: Columns, first: string): void {
  const kinds = el("tr", {}, el("th", { rowspan: "2" }, first));
  const names = el("tr");
  const groups: [string, Column[]][] = [
    [t().browsers, cols.browsers],
    [t().servers, cols.servers],
  ];
  for (const [label, list] of groups) {
    if (list.length === 0) continue;
    kinds.append(
      el("th", { class: "kind", colspan: String(list.length) }, label),
    );
    list.forEach((column, i) => {
      let th = headerCell(column, i);
      names.append(th);
      if (column[2] === "you") {
        onYou.push(() => {
          const next = headerCell(column, i);
          th.replaceWith(next);
          th = next;
        });
      }
    });
  }
  table.append(el("thead", {}, kinds, names));
}

function eachColumn(
  cols: Columns,
  fn: (column: Column, classes: string) => void,
): void {
  for (const list of [cols.browsers, cols.servers]) {
    list.forEach((column, i) => fn(column, classesOf(i, column[2])));
  }
}

/** The status of the features of a row, on a runtime. */
function status(column: Column, features: string[]): Status | undefined {
  const [, data, kind] = column;
  if (!data) return undefined;
  const values = features.map((f): Status | undefined =>
    kind === "reported" ? data.features[f] : data.features[f]?.native ?? "no"
  );
  if (values.some((v) => v === undefined)) return undefined;
  if (values.every((v) => v === "yes")) return "yes";
  if (values.every((v) => v === "no")) return "no";
  return "partial";
}

function showDetail(row: Row, column: Column, button: HTMLElement): void {
  for (const b of document.querySelectorAll("[aria-pressed=true]")) {
    b.setAttribute("aria-pressed", "false");
  }
  button.setAttribute("aria-pressed", "true");
  const [, data, kind] = column;
  if (!data) return;
  const r = data.runtime;
  const name = kind === "you"
    ? browserName(r.userAgent)
    : `${r.name} ${r.version}`.trim();
  const title = t().on(row.label, name, r.flags?.join(", "));
  const list = el("ul");
  if (kind === "reported") {
    list.append(
      el(
        "li",
        {},
        t().reported(data.reported.asOf),
        el("a", { href: data.reported.url }, t().source),
        data.reported.note ? ` ${data.reported.note}` : undefined,
      ),
    );
  } else {
    for (const f of row.features) {
      const feature: Feature | undefined = data.features[f];
      for (const [check, result] of Object.entries(feature?.checks ?? {})) {
        const prefix = row.features.length > 1 ? `${f}: ` : "";
        list.append(
          el(
            "li",
            {},
            `${result === true ? "✓" : "✕"} ${prefix}${check}`,
            typeof result === "string"
              ? el("span", { class: "error" }, ` — ${result}`)
              : undefined,
          ),
        );
      }
      if (
        feature?.supports !== undefined &&
        feature.supports !== (feature.native !== "no")
      ) {
        list.append(
          el(
            "li",
            {},
            t().supports(feature.supports, f),
          ),
        );
      }
    }
  }
  byId("detail").replaceChildren(el("h3", {}, title), list);
}

function groupRow(name: string, width: number): HTMLElement {
  return el(
    "tr",
    { class: "group" },
    el(
      "th",
      { colspan: String(width), scope: "colgroup" },
      t().groups[name] ?? name,
    ),
  );
}

/** The content of a cell of the table of the native support. */
function nativeCell(row: Row, column: Column): HTMLElement {
  const value = status(column, row.features);
  if (value === undefined) {
    return el("span", { class: "cell unknown" }, column[1] ? "?" : "…");
  }
  const button = el(
    "button",
    { type: "button", "aria-pressed": "false" },
    el(
      "span",
      { class: `cell ${value}` },
      t()[value] + (column[2] === "reported" ? " *" : ""),
    ),
  );
  button.addEventListener("click", () => showDetail(row, column, button));
  return button;
}

function renderNative(cols: Columns): void {
  const table = byId("native");
  table.replaceChildren();
  header(table, cols, t().feature);
  const body = el("tbody");
  const width = 1 + cols.browsers.length + cols.servers.length;
  for (const group of ROWS) {
    body.append(groupRow(group.name, width));
    for (const row of group.rows) {
      const tr = el("tr", {}, el("th", { scope: "row" }, row.label));
      eachColumn(cols, (column, classes) => {
        const td = el("td", { class: classes }, nativeCell(row, column));
        if (column[2] === "you") {
          onYou.push(() => td.replaceChildren(nativeCell(row, column)));
        }
        tr.append(td);
      });
      body.append(tr);
    }
  }
  table.append(body);
}

function webpqcCell(r: WebpqcResult): HTMLElement {
  if (r.notRun || r.works === null) {
    return el("span", {
      class: "cell unknown",
      title: t().notRunTitle,
    }, t().notRun);
  }
  if (!r.works) {
    return el("span", { class: "cell fail", title: r.error }, t().failed);
  }
  if (r.native === true) {
    return el("span", { class: "cell yes" }, t().native);
  }
  if (r.native === "partial") {
    // Which operations were done by which implementation.
    const title = Object.entries(r.delegated ?? {}).map(([m, used]) =>
      `${m}: ${used ? t().native : "TypeScript"}`
    ).join(", ");
    return el("span", { class: "cell partial", title }, t().partlyNative);
  }
  if (r.native === false) {
    return el("span", { class: "cell ts" }, "TypeScript");
  }
  return el("span", { class: "cell unknown" }, t().works);
}

function renderWebpqc(cols: Columns): void {
  // Only the runtimes on which webpqc was run.
  const ran: Columns = {
    browsers: cols.browsers.filter(([, , kind]) => kind !== "reported"),
    servers: cols.servers,
  };
  const table = byId("webpqc");
  table.replaceChildren();
  header(table, ran, t().algorithm);
  const body = el("tbody");
  const width = 1 + ran.browsers.length + ran.servers.length;
  for (const [group, names] of WEBPQC) {
    body.append(groupRow(group, width));
    for (const name of names) {
      const tr = el("tr", {}, el("th", { scope: "row" }, name));
      eachColumn(ran, (column, classes) => {
        const content = () => {
          const [, data, kind] = column;
          const r = kind === "reported" ? undefined : data?.webpqc[name];
          return r === undefined
            ? el("span", { class: "cell unknown" }, data ? "?" : "…")
            : webpqcCell(r);
        };
        const td = el("td", { class: `${classes} plain`.trim() }, content());
        if (column[2] === "you") {
          onYou.push(() => td.replaceChildren(content()));
        }
        tr.append(td);
      });
      body.append(tr);
    }
  }
  table.append(body);
}

const [results, reported] = await Promise.all([
  load<{ runtimes: Record<string, ProbeResult> }>(
    "./results.json",
  ),
  load<{ runtimes: Record<string, Reported> }>("./reported.json"),
]);
const cols = columns(
  results?.runtimes ?? {},
  reported?.runtimes ?? {},
  undefined,
);
renderWebpqc(cols);
renderNative(cols);

// The tables again in the other language. The details are cleared, as they
// were in the previous one.
const detail = byId("detail");
const placeholder = [...detail.childNodes];
document.addEventListener("langchange", () => {
  onYou.length = 0;
  renderWebpqc(cols);
  renderNative(cols);
  detail.replaceChildren(...placeholder);
});

/**
 * Probes this browser in a worker, so that the page responds meanwhile: the
 * TypeScript implementations take a second.
 */
function probeInWorker(): Promise<ProbeResult> {
  return new Promise((resolve, reject) => {
    const worker = new Worker(new URL("./probe-worker.js", import.meta.url), {
      type: "module",
    });
    const settle = (message: WorkerMessage) => {
      worker.terminate();
      if (message.result !== undefined) resolve(message.result);
      else reject(new Error(message.error ?? "The worker failed."));
    };
    worker.onmessage = (e: MessageEvent<WorkerMessage>) => settle(e.data);
    worker.onerror = (e) => settle({ error: e.message });
  });
}

// Probe this browser.
try {
  let you: ProbeResult;
  try {
    you = await probeInWorker();
  } catch {
    // A browser without module workers: in this thread.
    you = await runProbe();
  }
  // The first column is the one of this browser.
  const column = cols.browsers[0];
  if (column[2] === "you") column[1] = you;
  for (const update of onYou) update();
} catch (e: unknown) {
  console.error(e);
}
