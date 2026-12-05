/**
 * The probe with the packages of webpqc: what every runtime runs. It is
 * bundled with the packages, from the sources of this repository.
 */

import * as fndsa from "@webpqc/fndsa";
import * as hqc from "@webpqc/hqc";
import * as mldsa from "@webpqc/mldsa";
import * as mlkem from "@webpqc/mlkem";
import * as slhdsa from "@webpqc/slhdsa";

import { probe } from "./probe.ts";
import type { Lib, ProbeOptions, ProbeResult } from "./probe.ts";

export { GROUPS, UNSPECIFIED } from "./probe.ts";
export type { ProbeResult } from "./probe.ts";

export function runProbe(options?: ProbeOptions): Promise<ProbeResult> {
  return probe({
    mlkem: mlkem as unknown as Lib,
    mldsa: mldsa as unknown as Lib,
    slhdsa: slhdsa as unknown as Lib,
    fndsa: fndsa as unknown as Lib,
    hqc: hqc as unknown as Lib,
  }, options);
}
