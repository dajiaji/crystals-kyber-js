/**
 * The probe with the packages of webpqc: what every runtime runs. It is
 * bundled with the packages, from the sources of this repository.
 */

import * as mldsa from "@webpqc/mldsa";
import * as mlkem from "@webpqc/mlkem";
import * as slhdsa from "@webpqc/slhdsa";

import { probe } from "./probe.ts";
import type { Lib, ProbeResult } from "./probe.ts";

export { GROUPS } from "./probe.ts";
export type { ProbeResult } from "./probe.ts";

export function runProbe(): Promise<ProbeResult> {
  return probe({
    mlkem: mlkem as unknown as Lib,
    mldsa: mldsa as unknown as Lib,
    slhdsa: slhdsa as unknown as Lib,
  });
}
