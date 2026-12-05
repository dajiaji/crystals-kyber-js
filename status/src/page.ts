/**
 * The script of the page (public/index.html): shows the results of the
 * probes, and probes the browser which opens the page.
 */

// Resolved to ./probe.js, the bundle which the browsers are probed with (see
// build.ts).
import { GROUPS, runProbe, UNSPECIFIED } from "./runner.ts";
import type { BundleData, BundleRow, Sizes } from "./bundle.ts";
import type { PerfData, PerfRow, Speed } from "./perf.ts";
import type { WorkerMessage } from "./probe-worker.ts";
import type { Feature, ProbeResult, Status, WebpqcResult } from "./probe.ts";

/**
 * Who probed the runtime of a column: the page, for the browser which opens
 * it, or the tool.
 */
type Kind = "you" | "probed";

type Column = [id: string, data: ProbeResult | undefined, kind: Kind];

interface Columns {
  browsers: Column[];
  servers: Column[];
}

/** The tables of the page: one of the browsers and one of the servers. */
type Kinds = keyof Columns;

const KINDS: Kinds[] = ["browsers", "servers"];

interface Row {
  label: string;
  features: string[];
}

/**
 * A group of rows. `unspecified`: the algorithms of webpqc which are not in
 * the Web Cryptography API yet, whose names are shown in gray.
 * `unsupported`: the algorithms of the API which webpqc does not implement.
 */
interface Group {
  name: string;
  rows: Row[];
  unspecified?: boolean;
  unsupported?: boolean;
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
    withFlag: "with the flag †",
    probeDate: "The date of the probe",
    feature: "Feature",
    algorithm: "Algorithm",
    on: (feature: string, runtime: string, flags: string | undefined) =>
      `${feature} on ${runtime}${flags ? ` with ${flags}` : ""}`,
    supports: (value: boolean, feature: string) =>
      `! SubtleCrypto.supports() says ${value} for ${feature}.`,
    notRun: "not run ‡",
    notRunTitle: "Not run: signing with it takes long in TypeScript",
    notInSpec: "—",
    notInSpecTitle: "Not in the Web Cryptography API yet",
    unsupported: "not supported",
    unsupportedTitle: "webpqc does not implement it",
    failed: "failed",
    native: "native",
    partlyNative: "partly native",
    works: "works",
    groups: {} as Record<string, string>,
    parameterSet: "Parameter set",
    operation: "Operation",
    wasm: "liboqs (WASM)",
    ratio: "webpqc / WASM",
    nativeOnly: "Web Crypto only",
    added: "webpqc − Web Crypto",
    bytes: "bytes",
    roles: {
      keygen: "key generation",
      encap: "encapsulation",
      decap: "decapsulation",
      sign: "signing",
      verify: "verification",
    } as Record<string, string>,
    notInWasm: "Not compared: liboqs implements an earlier version of HQC",
    notNative: "Not measured: not in the Web Cryptography API of Node.js, " +
      "which checks the bundles",
    notInApi: "Not in the Web Cryptography API",
    notInResults: "Not measured in these results",
    noBundle:
      "No sizes: the bundle size benchmark has not been run for this page.",
    ops: {
      keygen: "key generation",
      encap: "encapsulation",
      decap: "decapsulation",
      "import+encap": "import + encapsulation",
      "import+decap": "import + decapsulation",
      sign: "signing",
      verify: "verification",
      "import+sign": "import + signing",
      "import+verify": "import + verification",
    } as Record<string, string>,
    ts: "webpqc (TypeScript)",
    webCrypto: "Web Crypto (native)",
    opsPerSec: "ops/s",
    tsVsNative: "TypeScript / Web Crypto",
    tsVsWasm: "TypeScript / WASM",
    speedTitle: (s: Speed) =>
      `${s.mean.toPrecision(3)} ms per operation` +
      (s.rme === null ? "" : `, ±${s.rme.toFixed(1)}%`),
    keygenNotNative: "webpqc generates key pairs by itself",
    notDelegated: "Not measured: webpqc did not delegate it in this run",
    notNativeNode: "Not in the Web Cryptography API of Node.js",
    noPerf:
      "No performance: the performance benchmark has not been run for this page.",
  },
  ja: {
    yes: "✓ yes",
    partial: "◐ partial",
    no: "✕ no",
    thisBrowser: "このブラウザ",
    yourBrowser: "このブラウザ",
    probing: "調査中…",
    withFlag: "フラグ付き †",
    probeDate: "調査日",
    feature: "機能",
    algorithm: "アルゴリズム",
    on: (feature: string, runtime: string, flags: string | undefined) =>
      `${runtime}${flags ? `（${flags}）` : ""} での ${feature}`,
    supports: (value: boolean, feature: string) =>
      `! SubtleCrypto.supports() は ${feature} に ${value} を返しました。`,
    notRun: "not run ‡",
    notRunTitle: "未実行: TypeScript での署名に時間がかかるため",
    notInSpec: "—",
    notInSpecTitle: "Web Cryptography API にはまだありません",
    unsupported: "not supported",
    unsupportedTitle: "webpqc は実装していません",
    failed: "failed",
    native: "native",
    partlyNative: "partly native",
    works: "works",
    groups: {
      "Hybrid KEMs": "ハイブリッド KEM",
      "Methods": "メソッド",
    } as Record<string, string>,
    parameterSet: "パラメータセット",
    operation: "操作",
    wasm: "liboqs (WASM)",
    ratio: "webpqc / WASM",
    nativeOnly: "Web Crypto のみ",
    added: "webpqc − Web Crypto",
    bytes: "バイト",
    roles: {
      keygen: "鍵生成",
      encap: "カプセル化",
      decap: "脱カプセル化",
      sign: "署名",
      verify: "検証",
    } as Record<string, string>,
    notInWasm: "比較なし: liboqs が実装しているのは HQC の以前の版のため",
    notNative:
      "測定なし: バンドルを検証する Node.js の Web Cryptography API にないため",
    notInApi: "Web Cryptography API にありません",
    notInResults: "この結果では未測定",
    noBundle:
      "サイズなし: このページのためにバンドルサイズのベンチマークが実行されていません。",
    ops: {
      keygen: "鍵生成",
      encap: "カプセル化",
      decap: "脱カプセル化",
      "import+encap": "インポート + カプセル化",
      "import+decap": "インポート + 脱カプセル化",
      sign: "署名",
      verify: "検証",
      "import+sign": "インポート + 署名",
      "import+verify": "インポート + 検証",
    } as Record<string, string>,
    ts: "webpqc (TypeScript)",
    webCrypto: "Web Crypto (ネイティブ)",
    opsPerSec: "ops/s",
    tsVsNative: "TypeScript / Web Crypto",
    tsVsWasm: "TypeScript / WASM",
    speedTitle: (s: Speed) =>
      `1 回あたり ${s.mean.toPrecision(3)} ms` +
      (s.rme === null ? "" : `、±${s.rme.toFixed(1)}%`),
    keygenNotNative: "webpqc は鍵ペアを自分で生成します",
    notDelegated: "測定なし: この実行では webpqc が委譲しませんでした",
    notNativeNode: "Node.js の Web Cryptography API にありません",
    noPerf:
      "測定なし: このページのためにパフォーマンスのベンチマークが実行されていません。",
  },
};

/** The language of the page, which the script in index.html sets. */
function lang(): Lang {
  return document.documentElement.dataset.lang === "ja" ? "ja" : "en";
}

function t(): typeof TEXT.en {
  return TEXT[lang()];
}
// A browser before the build of its engine which Playwright installs.
const BROWSER_IDS = [
  "you",
  "chrome",
  "edge",
  "chromium",
  "firefox",
  "safari",
  "webkit",
  "servo",
  "ladybird",
];
const SERVER_ORDER = ["node", "electron", "deno", "bun", "workerd", "llrt"];
const UNSPECIFIED_GROUPS: Group[] = UNSPECIFIED.map((group) => ({
  name: group.name,
  rows: group.features.map((f) => ({ label: f, features: [f] })),
  unspecified: true,
}));
// The parameter sets of SLH-DSA of webpqc are the SHAKE ones.
const WEBPQC: Group[] = [
  ...GROUPS.filter((group) =>
    ["ML-KEM", "ML-DSA", "SLH-DSA"].includes(group.name)
  ).map((group) => ({
    name: group.name,
    rows: group.features.filter((f) => !f.includes("-SHA2-")).map((f) => ({
      label: f,
      features: [f],
    })),
  })),
  // In the API, but not in webpqc.
  ...GROUPS.filter((group) => group.name === "Hybrid KEMs").map((group) => ({
    name: group.name,
    rows: group.features.map((f) => ({ label: f, features: [f] })),
    unsupported: true,
  })),
  ...UNSPECIFIED_GROUPS,
];
// Those which are not in the API yet before the methods.
const ROWS: Group[] = GROUPS.map((group): Group => ({
  name: group.name,
  rows: group.features.map((f) => ({ label: f, features: [f] })),
}));
ROWS.splice(ROWS.length - 1, 0, ...UNSPECIFIED_GROUPS);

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
  // Servo and Ladybird also name Firefox and Chrome.
  const own = /(Servo|Ladybird)\/([\d.]+)/.exec(ua);
  if (own) return `${own[1]} ${own[2]}`;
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
  you: ProbeResult | undefined,
): Columns {
  const browsers: Column[] = [["you", you, "you"]];
  for (const id of BROWSER_IDS) {
    if (probed[id]) browsers.push([id, probed[id], "probed"]);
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

function header(table: HTMLElement, list: Column[], first: string): void {
  const names = el("tr", {}, el("th", { scope: "col" }, first));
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
  table.append(el("thead", {}, names));
}

/** The status of the features of a row, on a runtime. */
function status(column: Column, features: string[]): Status | undefined {
  const data = column[1];
  if (!data) return undefined;
  const values = features.map((f): Status => data.features[f]?.native ?? "no");
  if (values.every((v) => v === "yes")) return "yes";
  if (values.every((v) => v === "no")) return "no";
  return "partial";
}

function showDetail(
  row: Row,
  column: Column,
  button: HTMLElement,
  detail: HTMLElement,
): void {
  // Each table has its own details: only the cells of this one.
  const table = button.closest("table") ?? document;
  for (const b of table.querySelectorAll("td [aria-pressed=true]")) {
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
  detail.replaceChildren(el("h3", {}, title), list);
}

function groupRow(
  name: string,
  width: number,
  unspecified = false,
): HTMLElement {
  return el(
    "tr",
    { class: unspecified ? "group unspecified" : "group" },
    el(
      "th",
      { colspan: String(width), scope: "colgroup" },
      // The cell spans the table, so its label, not the cell, stays at the
      // left when the table is scrolled sideways.
      el(
        "span",
        { class: "label" },
        t().groups[name] ?? name,
        unspecified ? el("small", {}, ` — ${t().notInSpecTitle}`) : undefined,
      ),
    ),
  );
}

/** The header of a row, in gray for an algorithm which is not in the API. */
function rowHeader(row: Row, group: Group): HTMLElement {
  return el(
    "th",
    {
      scope: "row",
      class: group.unspecified ? "unspecified" : undefined,
      title: group.unspecified ? t().notInSpecTitle : undefined,
    },
    row.label,
  );
}

/** The content of a cell of the table of the native support. */
function nativeCell(
  row: Row,
  column: Column,
  detail: HTMLElement,
): HTMLElement {
  const value = status(column, row.features);
  if (value === undefined) {
    return el("span", { class: "cell unknown" }, "…");
  }
  const button = el(
    "button",
    { type: "button", "aria-pressed": "false" },
    el("span", { class: `cell ${value}` }, t()[value]),
  );
  button.addEventListener(
    "click",
    () => showDetail(row, column, button, detail),
  );
  return button;
}

function renderNative(kind: Kinds, list: Column[]): void {
  const table = byId(`native-${kind}`);
  const detail = byId(`detail-${kind}`);
  table.replaceChildren();
  header(table, list, t().feature);
  const body = el("tbody");
  const width = 1 + list.length;
  for (const group of ROWS) {
    body.append(groupRow(group.name, width, group.unspecified));
    for (const row of group.rows) {
      const tr = el("tr", {}, rowHeader(row, group));
      list.forEach((column, i) => {
        // Not asked: no specification names it.
        const cell = () =>
          group.unspecified
            ? el("span", {
              class: "cell none",
              title: t().notInSpecTitle,
            }, t().notInSpec)
            : nativeCell(row, column, detail);
        const td = el("td", { class: classesOf(i, column[2]) }, cell());
        if (column[2] === "you") {
          onYou.push(() => td.replaceChildren(cell()));
        }
        tr.append(td);
      });
      body.append(tr);
    }
  }
  table.append(body);
}

function webpqcCell(r: WebpqcResult): HTMLElement {
  // A result of an earlier probe, which did not run every parameter set.
  // Not run, here or by an earlier probe: the reason is shown.
  if (r.notRun) {
    return el("span", {
      class: "cell unknown",
      title: t().notRunTitle,
    }, t().notRun);
  }
  if (typeof r.works !== "boolean") {
    return el("span", { class: "cell unknown" }, "?");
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

function renderWebpqc(kind: Kinds, list: Column[]): void {
  const table = byId(`webpqc-${kind}`);
  table.replaceChildren();
  header(table, list, t().algorithm);
  const body = el("tbody");
  const width = 1 + list.length;
  for (const group of WEBPQC) {
    body.append(groupRow(group.name, width, group.unspecified));
    for (const row of group.rows) {
      const tr = el("tr", {}, rowHeader(row, group));
      list.forEach((column, i) => {
        const classes = classesOf(i, column[2]);
        const content = () => {
          if (group.unsupported) {
            return el("span", {
              class: "cell none",
              title: t().unsupportedTitle,
            }, t().unsupported);
          }
          const data = column[1];
          // Not run by a probe before it was added.
          const r = data?.webpqc[row.label];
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

/** The groups of the table of the sizes, by the prefix of the suite. */
const BUNDLE_GROUPS: [prefix: string, name: string][] = [
  ["mlkem", "ML-KEM"],
  ["mldsa", "ML-DSA"],
  ["slhdsa", "SLH-DSA"],
  ["fndsa", "FN-DSA"],
  ["hqc", "HQC"],
];

type Compression = keyof Sizes;

const bytes = (n: number) => n.toLocaleString("en-US");

function renderBundle(data: BundleData | undefined, by: Compression): void {
  const table = byId("bundle-sizes");
  if (data === undefined) {
    table.replaceChildren(
      el("tbody", {}, el("tr", {}, el("td", { class: "plain" }, t().noBundle))),
    );
    return;
  }
  table.replaceChildren(
    el(
      "thead",
      {},
      el(
        "tr",
        {},
        el("th", { scope: "col" }, t().parameterSet),
        el("th", { scope: "col", class: "first role" }, t().operation),
        el(
          "th",
          { scope: "col", class: "num" },
          "webpqc",
          el("small", {}, t().bytes),
        ),
        el(
          "th",
          { scope: "col", class: "num first" },
          t().nativeOnly,
          el("small", {}, t().bytes),
        ),
        el(
          "th",
          { scope: "col", class: "num" },
          t().added,
          el("small", {}, t().bytes),
        ),
        el(
          "th",
          { scope: "col", class: "num first" },
          t().wasm,
          el("small", {}, t().bytes),
        ),
        el("th", { scope: "col", class: "num" }, t().ratio),
      ),
    ),
  );
  const body = el("tbody");
  for (const [prefix, name] of BUNDLE_GROUPS) {
    const rows = data.rows.filter((r) => r.id.startsWith(prefix));
    if (rows.length === 0) continue;
    body.append(groupRow(name, 7));
    // The rows of a parameter set, in the order of the benchmark.
    const sets = new Map<string, BundleRow[]>();
    for (const row of rows) {
      sets.set(row.label, [...(sets.get(row.label) ?? []), row]);
    }
    for (const [label, list] of sets) {
      list.forEach((row, i) => {
        const tr = el("tr", { class: i === 0 ? "set" : undefined });
        if (i === 0) {
          tr.append(
            el(
              "th",
              { scope: "rowgroup", rowspan: String(list.length) },
              label,
            ),
          );
        }
        const webpqc = row.webpqc[by];
        const wasm = row.wasm?.[by];
        const native = row.native?.[by];
        // SLH-DSA is in the API, but not in Node.js. ML-KEM and ML-DSA are
        // measured, but not in the results of an earlier benchmark.
        const notNative = prefix === "slhdsa"
          ? t().notNative
          : prefix === "mlkem" || prefix === "mldsa"
          ? t().notInResults
          : t().notInApi;
        const none = (title: string, first = false) =>
          el("td", { class: `num muted${first ? " first" : ""}`, title }, "—");
        tr.append(
          el("td", { class: "first role" }, t().roles[row.role] ?? row.role),
          el("td", { class: "num strong" }, bytes(webpqc)),
          native === undefined
            ? none(notNative, true)
            : el("td", { class: "num first" }, bytes(native)),
          native === undefined
            ? none(notNative)
            : el("td", { class: "num added" }, `+${bytes(webpqc - native)}`),
          wasm === undefined
            ? none(t().notInWasm, true)
            : el("td", { class: "num first" }, bytes(wasm)),
          wasm === undefined
            ? none(t().notInWasm)
            : el("td", { class: "num" }, `${(webpqc / wasm).toFixed(2)}×`),
        );
        body.append(tr);
      });
    }
  }
  table.append(body);
}

// The sizes and the performance are loaded on their own, so that the tables
// of the other tabs do not wait for them. Undefined until they are loaded,
// and after it if there are none.
let bundleData: BundleData | undefined;
let bundleLoaded = false;
let compression: Compression = "gzip";
const switches = [
  ...document.querySelectorAll<HTMLButtonElement>("[data-compression]"),
];
function renderBundleTab(): void {
  for (const button of switches) {
    button.setAttribute(
      "aria-pressed",
      String(button.dataset.compression === compression),
    );
  }
  if (bundleLoaded) renderBundle(bundleData, compression);
  else byId("bundle-sizes").replaceChildren();
  // What is said of the results, which there may not be.
  for (const node of document.querySelectorAll<HTMLElement>("[data-bundle]")) {
    node.hidden = bundleData === undefined;
  }
  for (
    const node of document.querySelectorAll<HTMLElement>("[data-bundle-if]")
  ) {
    // The date, which the results of an earlier benchmark do not have.
    node.hidden = bundleData?.measuredAt === undefined;
  }
  for (
    const node of document.querySelectorAll<HTMLElement>(
      "[data-bundle-verified]",
    )
  ) {
    node.hidden = bundleData === undefined ||
      String(bundleData.verified) !== node.dataset.bundleVerified;
  }
  if (bundleData === undefined) return;
  for (
    const node of document.querySelectorAll<HTMLElement>("[data-bundle-field]")
  ) {
    const field = node.dataset.bundleField as keyof BundleData;
    node.textContent = String(bundleData[field] ?? "");
  }
}
for (const button of switches) {
  button.addEventListener("click", () => {
    compression = button.dataset.compression as Compression;
    renderBundleTab();
  });
}
renderBundleTab();
void load<BundleData>("./bundle.json").then((data) => {
  bundleData = data;
  bundleLoaded = true;
  renderBundleTab();
});

/** Operations per second: three significant digits below 100. */
function opsPerSec(hz: number): string {
  return hz >= 100 ? Math.round(hz).toLocaleString("en-US") : hz.toPrecision(3);
}

function renderPerf(data: PerfData | undefined): void {
  const table = byId("perf-speeds");
  if (data === undefined) {
    table.replaceChildren(
      el("tbody", {}, el("tr", {}, el("td", { class: "plain" }, t().noPerf))),
    );
    return;
  }
  const head = (text: string, cls: string, unit?: string) =>
    el(
      "th",
      { scope: "col", class: cls },
      text,
      unit === undefined ? undefined : el("small", {}, unit),
    );
  table.replaceChildren(
    el(
      "thead",
      {},
      el(
        "tr",
        {},
        el("th", { scope: "col" }, t().parameterSet),
        head(t().operation, "first role"),
        head(t().ts, "num", t().opsPerSec),
        head(t().webCrypto, "num first", t().opsPerSec),
        head(t().tsVsNative, "num"),
        head(t().wasm, "num first", t().opsPerSec),
        head(t().tsVsWasm, "num"),
      ),
    ),
  );
  const speed = (s: Speed, cls: string) =>
    el("td", { class: cls, title: t().speedTitle(s) }, opsPerSec(s.hz));
  const ratio = (a: Speed, b: Speed) =>
    el("td", { class: "num" }, `${(a.hz / b.hz).toFixed(2)}×`);
  const none = (title: string, first = false) =>
    el("td", { class: `num muted${first ? " first" : ""}`, title }, "—");
  const body = el("tbody");
  for (const [prefix, name] of BUNDLE_GROUPS) {
    const rows = data.rows.filter((r) => r.id.startsWith(prefix));
    if (rows.length === 0) continue;
    body.append(groupRow(name, 7));
    const sets = new Map<string, PerfRow[]>();
    for (const row of rows) {
      sets.set(row.label, [...(sets.get(row.label) ?? []), row]);
    }
    for (const [label, list] of sets) {
      list.forEach((row, i) => {
        const tr = el("tr");
        if (i === 0) {
          tr.append(
            el(
              "th",
              { scope: "rowgroup", rowspan: String(list.length) },
              label,
            ),
          );
        }
        // Why there is no native number: webpqc generates key pairs itself,
        // and delegates ML-KEM and ML-DSA only, where Node.js has them.
        const notNative = row.op === "keygen"
          ? t().keygenNotNative
          : prefix === "mlkem" || prefix === "mldsa"
          ? t().notDelegated
          : prefix === "slhdsa"
          ? t().notNativeNode
          : t().notInApi;
        tr.append(
          el("td", { class: "first role" }, t().ops[row.op] ?? row.op),
          speed(row.ts, "num strong"),
          row.native === undefined
            ? none(notNative, true)
            : speed(row.native, "num first"),
          row.native === undefined
            ? none(notNative)
            : ratio(row.ts, row.native),
          row.wasm === undefined
            ? none(t().notInWasm, true)
            : speed(row.wasm, "num first"),
          row.wasm === undefined
            ? none(t().notInWasm)
            : ratio(row.ts, row.wasm),
        );
        body.append(tr);
      });
    }
  }
  table.append(body);
}

let perfData: PerfData | undefined;
let perfLoaded = false;
function renderPerfTab(): void {
  if (perfLoaded) renderPerf(perfData);
  else byId("perf-speeds").replaceChildren();
  for (const node of document.querySelectorAll<HTMLElement>("[data-perf]")) {
    node.hidden = perfData === undefined;
  }
  // The machine, and the runner of GitHub Actions, which may not be known.
  const { cores, memory, runner } = perfData ?? {};
  const shown: Record<string, boolean> = {
    // The date, which the results of an earlier benchmark do not have.
    date: perfData?.measuredAt !== undefined,
    machine: cores !== undefined && memory !== undefined,
    runner: runner !== undefined,
    image: runner?.image !== undefined,
  };
  for (
    const node of document.querySelectorAll<HTMLElement>("[data-perf-if]")
  ) {
    node.hidden = !shown[node.dataset.perfIf ?? ""];
  }
  if (perfData === undefined) return;
  const fields: Record<string, string | undefined> = {
    measuredAt: perfData.measuredAt,
    revision: perfData.revision,
    node: perfData.node,
    platform: perfData.platform,
    cpu: perfData.cpu,
    liboqsVersion: perfData.liboqsVersion,
    cores: cores?.toString(),
    memory: memory === undefined ? undefined : (memory / 2 ** 30).toFixed(1),
    image: runner?.image,
  };
  for (
    const node of document.querySelectorAll<HTMLElement>("[data-perf-field]")
  ) {
    node.textContent = fields[node.dataset.perfField ?? ""] ?? "";
  }
  for (const node of document.querySelectorAll("a[data-perf-run]")) {
    if (runner) node.setAttribute("href", runner.url);
  }
}
renderPerfTab();
void load<PerfData>("./perf.json").then((data) => {
  perfData = data;
  perfLoaded = true;
  renderPerfTab();
});
// Before the results of the runtimes are awaited, so that the sizes and the
// performance follow the language however long those take.
document.addEventListener("langchange", () => {
  renderBundleTab();
  renderPerfTab();
});

const results = await load<{ runtimes: Record<string, ProbeResult> }>(
  "./results.json",
);
const cols = columns(results?.runtimes ?? {}, undefined);

function render(): void {
  for (const kind of KINDS) {
    renderNative(kind, cols[kind]);
    renderWebpqc(kind, cols[kind]);
  }
}
render();

// The tables again in the other language. The details are cleared, as they
// were in the previous one.
const placeholders = KINDS.map((kind) => {
  const detail = byId(`detail-${kind}`);
  return [detail, [...detail.childNodes]] as const;
});
document.addEventListener("langchange", () => {
  onYou.length = 0;
  render();
  for (const [detail, nodes] of placeholders) detail.replaceChildren(...nodes);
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
    // Without the slow parameter sets, which would stop the page.
    you = await runProbe({ slow: false });
  }
  // The first column is the one of this browser.
  const column = cols.browsers[0];
  if (column[2] === "you") column[1] = you;
  for (const update of onYou) update();
} catch (e: unknown) {
  console.error(e);
}
