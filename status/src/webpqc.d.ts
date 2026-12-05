/**
 * The packages of webpqc, which esbuild resolves to the sources of this
 * repository (see build.ts). They are not type-checked with this tool, and
 * the probe calls their functions by name, per parameter set.
 */
declare module "@webpqc/fndsa";
declare module "@webpqc/hqc";
declare module "@webpqc/mlkem";
declare module "@webpqc/mldsa";
declare module "@webpqc/slhdsa";
