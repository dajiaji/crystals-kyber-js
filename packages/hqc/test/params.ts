import {
  createHqc1Decapsulator,
  createHqc1Encapsulator,
  createHqc3Decapsulator,
  createHqc3Encapsulator,
  createHqc5Decapsulator,
  createHqc5Encapsulator,
  deriveHqc1KeyPair,
  deriveHqc3KeyPair,
  deriveHqc5KeyPair,
  generateHqc1Decapsulator,
  generateHqc1KeyPair,
  generateHqc3Decapsulator,
  generateHqc3KeyPair,
  generateHqc5Decapsulator,
  generateHqc5KeyPair,
  type HqcCreateOptions,
  type HqcDecapsulatorInterface,
  type HqcEncapsulatorInterface,
} from "../mod.ts";
import { HQC_1, HQC_3, HQC_5, type HqcParams } from "../src/params.ts";

/**
 * A parameter set of HQC with its functions, and with the values of the HQC
 * specifications v5.1 (Tables 4, 6, 7, 8 and 9), which the tests check the
 * implementation against.
 */
export interface HqcTestParams {
  /** The name of the parameter set. */
  name: string;
  /** The directory of its test vectors. */
  dir: string;
  /** The parameter set of the implementation. */
  core: HqcParams;
  generateKeyPair(): Promise<[Uint8Array, Uint8Array]>;
  deriveKeyPair(seed: Uint8Array): Promise<[Uint8Array, Uint8Array]>;
  createEncapsulator(
    pk: Uint8Array,
    opts?: HqcCreateOptions,
  ): Promise<HqcEncapsulatorInterface>;
  createDecapsulator(
    sk: Uint8Array,
    opts?: HqcCreateOptions,
  ): Promise<HqcDecapsulatorInterface>;
  generateDecapsulator(
    opts?: HqcCreateOptions,
  ): Promise<[Uint8Array, HqcDecapsulatorInterface]>;
  n: number;
  n1: number;
  /** The multiplicity of the duplicated Reed-Muller code. */
  multiplicity: number;
  k1: number;
  t1: number;
  omega: number;
  omegaR: number;
  omegaE: number;
  maskN: number;
  rejectionThreshold: number;
  pkSize: number;
  skSize: number;
  ctSize: number;
  ssSize: number;
}

export const HQC_PARAMS: HqcTestParams[] = [
  {
    name: "HQC-1",
    dir: "hqc-1",
    core: HQC_1,
    generateKeyPair: generateHqc1KeyPair,
    deriveKeyPair: deriveHqc1KeyPair,
    createEncapsulator: createHqc1Encapsulator,
    createDecapsulator: createHqc1Decapsulator,
    generateDecapsulator: generateHqc1Decapsulator,
    n: 17669,
    n1: 46,
    multiplicity: 3,
    k1: 16,
    t1: 15,
    omega: 67,
    omegaR: 76,
    omegaE: 76,
    maskN: 0x1f,
    rejectionThreshold: 16767881,
    pkSize: 2241,
    skSize: 32,
    ctSize: 4433,
    ssSize: 32,
  },
  {
    name: "HQC-3",
    dir: "hqc-3",
    core: HQC_3,
    generateKeyPair: generateHqc3KeyPair,
    deriveKeyPair: deriveHqc3KeyPair,
    createEncapsulator: createHqc3Encapsulator,
    createDecapsulator: createHqc3Decapsulator,
    generateDecapsulator: generateHqc3Decapsulator,
    n: 35851,
    n1: 56,
    multiplicity: 5,
    k1: 24,
    t1: 16,
    omega: 101,
    omegaR: 114,
    omegaE: 114,
    maskN: 0x07,
    rejectionThreshold: 16742417,
    pkSize: 4514,
    skSize: 32,
    ctSize: 8978,
    ssSize: 32,
  },
  {
    name: "HQC-5",
    dir: "hqc-5",
    core: HQC_5,
    generateKeyPair: generateHqc5KeyPair,
    deriveKeyPair: deriveHqc5KeyPair,
    createEncapsulator: createHqc5Encapsulator,
    createDecapsulator: createHqc5Decapsulator,
    generateDecapsulator: generateHqc5Decapsulator,
    n: 57637,
    n1: 90,
    multiplicity: 5,
    k1: 32,
    t1: 29,
    omega: 132,
    omegaR: 150,
    omegaE: 150,
    maskN: 0x1f,
    rejectionThreshold: 16772367,
    pkSize: 7237,
    skSize: 32,
    ctSize: 14421,
    ssSize: 32,
  },
];
