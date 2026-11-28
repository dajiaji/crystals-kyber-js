import { describeAcvp } from "./acvp.ts";

// One signature for each test group. See describeAcvp().
describeAcvp("SLH-DSA-SHAKE-128f", { sigGen: 4 });
