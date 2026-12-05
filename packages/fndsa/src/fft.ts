/*
 * FFT over the ring of FN-DSA, on IEEE 754 binary64 values.
 *
 * This is a port of fft.c of the reference implementation of Falcon
 * (round 3), which is under the MIT license:
 *
 * Copyright (c) 2017-2019  Falcon Project
 * Author: Thomas Pornin <thomas.pornin@nccgroup.com>
 *
 * A polynomial of degree less than n = 2^logn is n values: in the FFT
 * representation, the real parts of n/2 complex values and then their
 * imaginary parts (the other n/2 values are their conjugates).
 *
 * Only +, -, * and / are used, which are correctly rounded in every runtime
 * and are not fused, so the results are those of the reference
 * implementation, bit for bit.
 */

/**
 * cos(j * pi / 1024) for j = 0..512, correctly rounded, as big-endian
 * binary64 values in hexadecimal. Math.cos is not used: its result may
 * differ between runtimes, and so would the signatures.
 */
const COS_HEX =
  "3ff00000000000003feffff621621d023fefffd8858e8a923fefffa72c978c4f3fefff62169b92db3fefff0943c53bd13feffe9cb44b51a13feffe1c6870cb773feffd886084cd0d3feffce09ce2a6793feffc251df1d3f83feffb55e425fdae3feffa72effef75d3feff97c4208c0143feff871dadb81df3feff753bb1b91643feff621e3796d7e3feff4dc54b1bed33feff3830f8d575c3feff21614e131ed3feff095658e71ad3fefef01028261913fefed58ecb673c43fefeb9d2530410f3fefe9cdad01883a3fefe7ea85482d603fefe5f3af2e39403fefe3e92be9d8863fefe1cafcbd5b093fefdf9922f733073fefdd539ff1f4563fefdafa7514538c3fefd88da3d125263fefd60d2da75c9e3fefd37914220b843fefd0d158d860873fefce15fd6da67b3fefcb47039143543fefc8646cfeb7213fefc56e3b7d9af63fefc26470e19fd33fefbf470f0a8d883fefbc1617e441863fefb8d18d66adb73fefb5797195d7413fefb20dc681d54d3fefae8e8e46cfbb3fefaafbcb0cfddc3fefa7557f08a5173fefa39bac7a17913fef9fce55adb2c83fef9bed7cfbde293fef97f924c9099b3fef93f14f85ac083fef8fd5ffae41db3fef8ba737cb4b783fef8764fa714ba93fef830f4a40c60c3fef7ea629e63d6e3fef7a299c1a322a3fef7599a3a120773fef70f6434b7eb73fef6c3f7df5bbb73fef677556883cee3fef6297cff75cb03fef5da6ed43685d3fef58a2b1789e843fef538b1faf2d073fef4e603b0b2f2d3fef492206bcabb43fef43d085ff92dd3fef3e6bbc1bbc653fef38f3ac64e5893fef33685a3aaef03fef2dc9c9089a9d3fef2817fc4609ce3fef2252f7763ada3fef1c7abe2847083fef168f53f7205d3fef1090bc898f5f3fef0a7efb9230d73fef045a14cf738c3feefe220c0b95ec3feef7d6e51ca3c03feef178a3e473c23feeeb074c50a5443feee482e25a9dbc3feeddeb6a0786513feed740e76849633feed0835e9990093feec9b2d3c3bf843feec2cf4b1af6b23feebbd8c8df0b743feeb4cf515b88113feeadb2e8e7a88e3feea68393e658003fee9f4156c62dda3fee97ec36016b303fee9084361df7f23fee89095bad60253fee817bab4cd10d3fee79db29a5165a3fee7227db6a97443fee6a61c55d53a73fee6288ec48e1123fee5a9d550467d33fee529f04729ffc3fee4a8dff81ce5e3fee426a4b2bc17e3fee3a33ec75ce853fee31eae870ce253fee298f4439197a3fee212104f686e53fee18a02fdc66d93fee100cca2980ac3fee0766d9280f543fedfeae622dbe2b3fedf5e36a9ba59c3feded05f7de47da3fede4160f6d8d813feddb13b6ccc23c3fedd1fef38a915a3fedc8d7cb4102603fedbf9e4395759a3fedb6526238a09b3fedacf42ce68ab93feda383a96689883fed9a00dd8b3d463fed906bcf328d463fed86c48445a44f3fed7d0b02b8ecf93fed733f508c0dff3fed696173c9e68b3fed5f7172888a7f3fed556f52e93eb13fed4b5b1b1875243fed4134d14dc93a3fed36fc7bcbfbdc3fed2cb220e0ef9f3fed2255c6e5a4e13fed17e7743e35dc3fed0d672f59d2b93fed02d4feb2bd923fecf830e8ce467b3feced7af43cc7733fece2b32799a0603fecd7d9898b32f63fecccee20c2dea03fecc1f0f3fcfc5c3fecb6e20a00da993fecabc169a0b9003feca08f19b9c4493fec954b213411f53fec89f587029c133fec7e8e52233cf33fec7315899eaad73fec678b3488739b3fec5bef59fef85a3fec5042012b69073fec44833141c0043fec38b2f180bdb13fec2cd14931e3f13fec20de3fa971b03fec14d9dc465e573fec08c4267255493febfc9d25a1b1473febf064e15377dd3febe41b611154c13febd7c0ac6f952a3febcb54cb0d23273febbed7c49380ea3febb249a0b6c40d3feba5aa673590d23feb98fa1fd9155e3feb8c38d27504e93feb7f6686e792e93feb728345196e3e3feb658f14fdbc473feb5889fe9214053feb4b7409de79253feb3e4d3ef557123feb3115a5f37bf33feb23cd470013b43feb16742a4ca2f53feb090a581502003feafb8fd89f57b63feaee04b43c14743feae068f345ecef3fead2bc9e21d5113feac4ffbd3efac83feab7325916c0d43feaa9547a2cb98e3fea9b66290ea1a33fea8d676e545ad23fea7f58529fe69d3fea7138de9d60f53fea63091b02fae23fea54c91090f5233fea4678c8119ac83fea38184a593bc63fea29a7a04627823fea1b26d2c0a75e3fea0c95eabaf9373fe9fdf4f13149de3fe9ef43ef29af943fe9e082edb424723fe9d1b1f5ea80d53fe9c2d110f075c23fe9b3e047f387413fe9a4dfa42b06b23fe995cf2ed80d223fe986aef14575943fe9777ef4c7d7423fe9683f42bd7fe13fe958efe48e6dd73fe94990e3ac4a6c3fe93a22499263fb3fe92aa41fc5a8153fe91b166fd49da23fe90b7943575efe3fe8fbcca3ef940d3fe8ec109b486c493fe8dc45331698cc3fe8cc6a751846553fe8bc806b1517413fe8ac871ede1d883fe89c7e9a4dd4aa3fe88c66e7481ba13fe87c400fba2ebf3fe86c0a1d9aa1953fe85bc51ae958cc3fe84b7111af83fa3fe83b0e0bff976e3fe82a9c13f545ff3fe81a1b33b57acc3fe8098b756e52fa3fe7f8ece35717713fe7e83f87b036863fe7d7836cc33db23fe7c6b89ce2d3333fe7b5df226aafaf3fe7a4f707bf97d23fe79400574f55e53fe782fb1b90b35b3fe771e75f0372613fe760c52c3047643fe74f948da8d28d3fe73e558e0799423fe72d0837efff963fe71bac960e41bf3fe70a42b3176d7a3fe6f8ca99c95b753fe6e74454eaa8af3fe6d5afef4aafcd3fe6c40d73c182753fe6b25ced2fe29c3fe6a09e667f3bcd3fe68ed1eaa19c713fe67cf78491af103fe66b0f3f52b3863fe6591925f0783d3fe64715437f535b3fe63503a31c1be93fe622e44fec22ff3fe610b7551d2cdf3fe5fe7cbde56a103fe5ec34958370743fe5d9dee73e345c3fe5c77bbe65018c3fe5b50b264f74483fe5a28d2a5d72503fe59001d5f723df3fe57d69348ceca03fe56ac35197649f3fe55810389751373fe5454ff5159dfc3fe5328292a355963fe51fa81cd99aa63fe50cc09f59a09b3fe4f9cc25cca4863fe4e6cabbe3e5e93fe4d3bc6d589f7f3fe4c0a145ec00043fe4ad79516722f13fe49a449b9b09393fe48703306091ff3fe473b51b9873473fe4605a692b32a23fe44cf325091dd63fe4397f5b2a43803fe425ff178e6bb13fe41272663d108c3fe3fed9534556d43fe3eb33eabe06803fe3d78238c583443fe3c3c44981c5183fe3affa292050b93fe39c23e3d630293fe3884185dfeb223fe374531b817f8d3fe36058b10659f33fe34c5252c14de13fe338400d0c8e573fe32421ec49a61f3fe30ff7fce170353fe2fbc24b4410153fe2e780e3e8ea173fe2d333d34e9bb83fe2bedb25faf3ea3fe2aa76e87aeb583fe2960727629ca83fe2818bef4d3cba3fe26d054cdd12df3fe258734cbb71103fe243d5fb98ac1f3fe22f2d662c13e23fe21a799933eb593fe205baa17560d63fe1f0f08bbc861b3fe1dc1b64dc48723fe1c73b39ae68c83fe1b250171373bf3fe19d5a09f2b9b83fe188591f3a46e53fe1734d63dedb493fe15e36e4dbe2bc3fe14915af336ceb3fe133e9cfee254f3fe11eb3541b4b233fe1097248d0a9573fe0f426bb2a8e7e3fe0ded0b84bc4b63fe0c9704d5d898f3fe0b405878f85ec3fe09e907417c5e13fe089112032b08c3fe073879922ffee3fe05df3ec31b8b73fe0485626ae221a3fe032ae55edbd963fe01cfc874c3eb73fe00740c82b82e13fdfe2f64be712103fdfb7575c24d2de3fdf8ba4dbf89aba3fdf5fdee656cda33fdf3405963fd0673fdf081906bff7fe3fdedc1952ef78d63fdeb00695f256203fde83e0eaf851143fde57a86d3cd8253fde2b5d3806f63b3fddfeff66a941de3fddd28f1481cc583fdda60c5cfa10d93fdd79775b86e3893fdd4cd02ba8609d3fdd2016e8e9db5b3fdcf34baee1cd213fdcc66e9931c45e3fdc997fc38653893fdc6c7f4997000b3fdc3f6d472631293fdc1249d8011ee73fdbe51517ffc0d93fdbb7cf2304bd013fdb8a7814fd56933fdb5d1009e15cc03fdb2f971db319723fdb020d6c7f40093fdad473125cdc093fdaa6c82b6d3fca3fda790cd3dbf31b3fda4b4127dea1e53fda1d6543b50ac03fd9ef7943a8ed8a3fd9c17d440df9f23fd993716141bdff3fd96555b7ab948f3fd9372a63bc93d73fd908ef81ef7bd13fd8daa52ec8a4b03fd8ac4b86d5ed443fd87de2a6aea9633fd84f6aaaf3903f3fd820e3b04eaac43fd7f24dd37341e43fd7c3a9311dcce73fd794f5e613dfae3fd766340f2418f63fd73763c92610923fd7088530fa459f3fd6d998638a0cb63fd6aa9d7dc77e173fd67b949cad63cb3fd64c7ddd3f27c63fd61d595c88c2023fd5ee27379ea6933fd5bee78b9db3b63fd58f9a75ab1fdd3fd5604012f467b43fd530d880af3c243fd50163dc1970483fd4d1e24278e76a3fd4a253d11b82f33fd472b8a55710543fd44310dc8936f03fd4135c941766013fd3e39be96ec2713fd3b3cefa0414b73fd383f5e353b6ab3fd35410c2e181523fd3241fb638baaf3fd2f422daec03873fd2c41a4e9545203fd294062ed59f063fd263e6995554ba3fd233bbabc3bb713fd2038583d727be3fd1d3443f4cdb3e3fd1a2f7fbe8f2433fd172a0d77651773fd1423eefc693783fd111d262b1f6773fd0e15b4e1749ce3fd0b0d9cfdbdb903fd0804e05eb661e3fd04fb80e37fdae3fd01f1806b9fdd23fcfdcdc1adfedf93fcf7b7480bd38023fcf19f97b215f1b3fceb86b462de3483fce56ca1e101a1b3fcdf5163f01099a3fcd934fe54543113fcd31774d2cbdee3fcccf8cb312b2863fcc6d90535d74dd3fcc0b826a7e4f633fcba96334f15dad3fcb4732ef3d67223fcae4f1d5f3b9ab3fca82a025b004513fca203e1b1831da3fc9bdcbf2dc43663fc95b49e9b62afa3fc8f8b83c69a60b3fc8961727c418043fc83366e89c64c63fc7d0a7bbd2cb1c3fc76dd9de50bf313fc70afd8d08c4ff3fc6a81304f64ab23fc6451a831d830d3fc5e214448b3fc63fc57f008654cbde3fc51bdf8597c5f23fc4b8b17f79fa883fc45576b1293e5a3fc3f22f57db48933fc38edbb0cd8d143fc32b7bf94516a73fc2c8106e8e613a3fc264994dfd34093fc20116d4ec7bcf3fc19d8940be24e73fc139f0cedaf5773fc0d64dbcb267863fc072a047ba831d3fc00ee8ad6fb85b3fbf564e56a9730e3fbe8eb7fde4aa3f3fbdc70ecbae9fc93fbcff533b307dc13fbc3785c79ec2d53fbb6fa6ec38f64c3fbaa7b724495c033fb9dfb6eb24a85c3fb917a6bc29b42c3fb84f8712c130a13fb787586a5d5b213fb6bf1b3e79b1293fb5f6d00a9aa4193fb52e774a4d4d0a3fb46611792720963fb39d9f12c5a2993fb2d52092ce19f63fb20c9674ed444d3fb1440134d709b33fb07b614e4630643faf656e79f820e03fadd406f9808ec93fac428d12c0d7e33faab101bd5f83173fa91f65f10dd8143fa78dbaa58746863fa5fc00d290cd433fa46a396ff861793fa2d865759455cd3fa14685db42c17f3f9f693731d1cf013f9c454f4ce53b1d3f992155f7a3667e3f95fd4d21fab2263f92d936bbe30efd3f8f6a296ab997cb3f8921d1fcdec7843f82d96b0e5097033f7921f0fe6700713f6921f8becca4ba8000000000000000";

/**
 * GM[2k] + i * GM[2k + 1] = exp(i * pi * brv(k) / 1024), where brv reverses
 * 10 bits (fpr_gm_tab of the reference implementation).
 */
const GM: Float64Array = /* @__PURE__ */ (() => {
  const view = new DataView(new ArrayBuffer(8));
  const cos = new Float64Array(513);
  for (let j = 0; j <= 512; j++) {
    for (let b = 0; b < 8; b++) {
      view.setUint8(
        b,
        parseInt(COS_HEX.substring(16 * j + 2 * b, 16 * j + 2 * b + 2), 16),
      );
    }
    cos[j] = view.getFloat64(0);
  }
  const gm = new Float64Array(2048);
  for (let k = 1; k < 1024; k++) {
    let j = 0;
    for (let b = 0; b < 10; b++) {
      j |= ((k >> b) & 1) << (9 - b);
    }
    gm[2 * k] = j <= 512 ? cos[j] : -cos[1024 - j];
    gm[2 * k + 1] = cos[j <= 512 ? 512 - j : j - 512];
  }
  return gm;
})();

/** Converts a polynomial to the FFT representation, in place. */
export function FFT(f: Float64Array, logn: number): void {
  const n = 1 << logn;
  const hn = n >> 1;
  let t = hn;
  for (let u = 1, m = 2; u < logn; u++, m <<= 1) {
    const ht = t >> 1;
    const hm = m >> 1;
    for (let i1 = 0, j1 = 0; i1 < hm; i1++, j1 += t) {
      const j2 = j1 + ht;
      const sRe = GM[(m + i1) << 1];
      const sIm = GM[((m + i1) << 1) + 1];
      for (let j = j1; j < j2; j++) {
        const xRe = f[j];
        const xIm = f[j + hn];
        const aRe = f[j + ht];
        const aIm = f[j + ht + hn];
        const yRe = aRe * sRe - aIm * sIm;
        const yIm = aRe * sIm + aIm * sRe;
        f[j] = xRe + yRe;
        f[j + hn] = xIm + yIm;
        f[j + ht] = xRe - yRe;
        f[j + ht + hn] = xIm - yIm;
      }
    }
    t = ht;
  }
}

/** Converts a polynomial back from the FFT representation, in place. */
export function iFFT(f: Float64Array, logn: number): void {
  const n = 1 << logn;
  const hn = n >> 1;
  let t = 1;
  let m = n;
  for (let u = logn; u > 1; u--) {
    const hm = m >> 1;
    const dt = t << 1;
    for (let i1 = 0, j1 = 0; j1 < hn; i1++, j1 += dt) {
      const j2 = j1 + t;
      const sRe = GM[(hm + i1) << 1];
      const sIm = -GM[((hm + i1) << 1) + 1];
      for (let j = j1; j < j2; j++) {
        const xRe = f[j];
        const xIm = f[j + hn];
        const yRe = f[j + t];
        const yIm = f[j + t + hn];
        f[j] = xRe + yRe;
        f[j + hn] = xIm + yIm;
        const dRe = xRe - yRe;
        const dIm = xIm - yIm;
        f[j + t] = dRe * sRe - dIm * sIm;
        f[j + t + hn] = dRe * sIm + dIm * sRe;
      }
    }
    t = dt;
    m = hm;
  }
  if (logn > 0) {
    // 2 / n, a power of two.
    const ni = 2 / n;
    for (let u = 0; u < n; u++) {
      f[u] *= ni;
    }
  }
}

/** a += b */
export function polyAdd(a: Float64Array, b: Float64Array, logn: number): void {
  const n = 1 << logn;
  for (let u = 0; u < n; u++) {
    a[u] += b[u];
  }
}

/** a -= b */
export function polySub(a: Float64Array, b: Float64Array, logn: number): void {
  const n = 1 << logn;
  for (let u = 0; u < n; u++) {
    a[u] -= b[u];
  }
}

/** a = -a */
export function polyNeg(a: Float64Array, logn: number): void {
  const n = 1 << logn;
  for (let u = 0; u < n; u++) {
    a[u] = -a[u];
  }
}

/** a = adj(a), in the FFT representation. */
export function polyAdjFft(a: Float64Array, logn: number): void {
  const n = 1 << logn;
  for (let u = n >> 1; u < n; u++) {
    a[u] = -a[u];
  }
}

/** a *= b, in the FFT representation. */
export function polyMulFft(
  a: Float64Array,
  b: Float64Array,
  logn: number,
): void {
  const hn = (1 << logn) >> 1;
  for (let u = 0; u < hn; u++) {
    const aRe = a[u];
    const aIm = a[u + hn];
    const bRe = b[u];
    const bIm = b[u + hn];
    a[u] = aRe * bRe - aIm * bIm;
    a[u + hn] = aRe * bIm + aIm * bRe;
  }
}

/** a *= adj(b), in the FFT representation. */
export function polyMuladjFft(
  a: Float64Array,
  b: Float64Array,
  logn: number,
): void {
  const hn = (1 << logn) >> 1;
  for (let u = 0; u < hn; u++) {
    const aRe = a[u];
    const aIm = a[u + hn];
    const bRe = b[u];
    const bIm = -b[u + hn];
    a[u] = aRe * bRe - aIm * bIm;
    a[u + hn] = aRe * bIm + aIm * bRe;
  }
}

/** a *= adj(a), in the FFT representation. */
export function polyMulselfadjFft(a: Float64Array, logn: number): void {
  const hn = (1 << logn) >> 1;
  for (let u = 0; u < hn; u++) {
    const aRe = a[u];
    const aIm = a[u + hn];
    a[u] = aRe * aRe + aIm * aIm;
    a[u + hn] = 0;
  }
}

/** a *= x, for a real constant x. */
export function polyMulconst(a: Float64Array, x: number, logn: number): void {
  const n = 1 << logn;
  for (let u = 0; u < n; u++) {
    a[u] *= x;
  }
}

/** a /= b, in the FFT representation. */
export function polyDivFft(
  a: Float64Array,
  b: Float64Array,
  logn: number,
): void {
  const hn = (1 << logn) >> 1;
  for (let u = 0; u < hn; u++) {
    const aRe = a[u];
    const aIm = a[u + hn];
    let bRe = b[u];
    let bIm = b[u + hn];
    const m = 1 / (bRe * bRe + bIm * bIm);
    bRe = bRe * m;
    bIm = -bIm * m;
    a[u] = aRe * bRe - aIm * bIm;
    a[u + hn] = aRe * bIm + aIm * bRe;
  }
}

/**
 * d = 1 / (a * adj(a) + b * adj(b)), in the FFT representation. The result
 * is real: only the first half of d is set.
 */
export function polyInvnorm2Fft(
  d: Float64Array,
  a: Float64Array,
  b: Float64Array,
  logn: number,
): void {
  const hn = (1 << logn) >> 1;
  for (let u = 0; u < hn; u++) {
    const aRe = a[u];
    const aIm = a[u + hn];
    const bRe = b[u];
    const bIm = b[u + hn];
    d[u] = 1 / ((aRe * aRe + aIm * aIm) + (bRe * bRe + bIm * bIm));
  }
}

/** d = F * adj(f) + G * adj(g), in the FFT representation. */
export function polyAddMuladjFft(
  d: Float64Array,
  F: Float64Array,
  G: Float64Array,
  f: Float64Array,
  g: Float64Array,
  logn: number,
): void {
  const hn = (1 << logn) >> 1;
  for (let u = 0; u < hn; u++) {
    const FRe = F[u];
    const FIm = F[u + hn];
    const GRe = G[u];
    const GIm = G[u + hn];
    const fRe = f[u];
    const fIm = -f[u + hn];
    const gRe = g[u];
    const gIm = -g[u + hn];
    const aRe = FRe * fRe - FIm * fIm;
    const aIm = FRe * fIm + FIm * fRe;
    const bRe = GRe * gRe - GIm * gIm;
    const bIm = GRe * gIm + GIm * gRe;
    d[u] = aRe + bRe;
    d[u + hn] = aIm + bIm;
  }
}

/**
 * a *= b, where b is self-adjoint (real in the FFT representation): only
 * the first half of b is read.
 */
export function polyMulAutoadjFft(
  a: Float64Array,
  b: Float64Array,
  logn: number,
): void {
  const hn = (1 << logn) >> 1;
  for (let u = 0; u < hn; u++) {
    a[u] *= b[u];
    a[u + hn] *= b[u];
  }
}

/**
 * a /= b, where b is self-adjoint (real in the FFT representation): only
 * the first half of b is read.
 */
export function polyDivAutoadjFft(
  a: Float64Array,
  b: Float64Array,
  logn: number,
): void {
  const hn = (1 << logn) >> 1;
  for (let u = 0; u < hn; u++) {
    const ib = 1 / b[u];
    a[u] *= ib;
    a[u + hn] *= ib;
  }
}

/**
 * The LDL decomposition of the self-adjoint matrix [[g00, g01], [adj(g01),
 * g11]]: d11 and l10 are set so that it is L * diag(g00, d11) * adj(L) with
 * L = [[1, 0], [l10, 1]]. The inputs are not modified.
 */
export function polyLDLmvFft(
  d11: Float64Array,
  l10: Float64Array,
  g00: Float64Array,
  g01: Float64Array,
  g11: Float64Array,
  logn: number,
): void {
  const hn = (1 << logn) >> 1;
  for (let u = 0; u < hn; u++) {
    const g00Re = g00[u];
    const g00Im = g00[u + hn];
    const g01Re = g01[u];
    const g01Im = g01[u + hn];
    const g11Re = g11[u];
    const g11Im = g11[u + hn];
    // mu = g01 / g00
    const m = 1 / (g00Re * g00Re + g00Im * g00Im);
    const iRe = g00Re * m;
    const iIm = -g00Im * m;
    const muRe = g01Re * iRe - g01Im * iIm;
    const muIm = g01Re * iIm + g01Im * iRe;
    // mu * adj(g01)
    const cIm = -g01Im;
    const tRe = muRe * g01Re - muIm * cIm;
    const tIm = muRe * cIm + muIm * g01Re;
    d11[u] = g11Re - tRe;
    d11[u + hn] = g11Im - tIm;
    l10[u] = muRe;
    l10[u + hn] = -muIm;
  }
}

/**
 * Splits f, in the FFT representation, to f0 and f1 of half its degree,
 * such that f = f0(x^2) + x * f1(x^2).
 */
export function polySplitFft(
  f0: Float64Array,
  f1: Float64Array,
  f: Float64Array,
  logn: number,
): void {
  const hn = (1 << logn) >> 1;
  const qn = hn >> 1;
  // For n = 2, which the loop below does not cover.
  f0[0] = f[0];
  f1[0] = f[hn];
  for (let u = 0; u < qn; u++) {
    const aRe = f[u << 1];
    const aIm = f[(u << 1) + hn];
    const bRe = f[(u << 1) + 1];
    const bIm = f[(u << 1) + 1 + hn];
    f0[u] = (aRe + bRe) * 0.5;
    f0[u + qn] = (aIm + bIm) * 0.5;
    const tRe = aRe - bRe;
    const tIm = aIm - bIm;
    const sRe = GM[(u + hn) << 1];
    const sIm = -GM[((u + hn) << 1) + 1];
    f1[u] = (tRe * sRe - tIm * sIm) * 0.5;
    f1[u + qn] = (tRe * sIm + tIm * sRe) * 0.5;
  }
}

/** The inverse of {@link polySplitFft}. */
export function polyMergeFft(
  f: Float64Array,
  f0: Float64Array,
  f1: Float64Array,
  logn: number,
): void {
  const hn = (1 << logn) >> 1;
  const qn = hn >> 1;
  f[0] = f0[0];
  f[hn] = f1[0];
  for (let u = 0; u < qn; u++) {
    const aRe = f0[u];
    const aIm = f0[u + qn];
    const cRe = f1[u];
    const cIm = f1[u + qn];
    const sRe = GM[(u + hn) << 1];
    const sIm = GM[((u + hn) << 1) + 1];
    const bRe = cRe * sRe - cIm * sIm;
    const bIm = cRe * sIm + cIm * sRe;
    f[u << 1] = aRe + bRe;
    f[(u << 1) + hn] = aIm + bIm;
    f[(u << 1) + 1] = aRe - bRe;
    f[(u << 1) + 1 + hn] = aIm - bIm;
  }
}
