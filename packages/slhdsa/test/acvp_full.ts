/**
 * The tests with all the ACVP vectors: every key pair is derived, and every
 * signature is generated. They take about ten minutes, so they are not a
 * part of `deno task test`, which does only some of them:
 *
 *   deno task test:full
 */
import { describeAcvp } from "./acvp.ts";
import { PARAMETER_SETS } from "./utils.ts";

PARAMETER_SETS.forEach((parameterSet) => describeAcvp(parameterSet));
