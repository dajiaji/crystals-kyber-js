import { describeAcvp } from "./acvp.ts";

// Key generation and signing with this parameter set take long. See
// describeAcvp().
describeAcvp("SLH-DSA-SHAKE-192s", { keyGen: 2, sigGen: 1 });
