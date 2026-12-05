/** The modulus q. */
export const Q = 12289;

/** The length of the nonce (the salt r) of a signature in octets. */
export const NONCE_LEN = 40;

/** The size of the seed of key generation, and of signing, in octets. */
export const SEED_SIZE = 48;

/** The header of a public key: 0x00 + logn. */
export const PK_HEADER = 0x00;

/** The header of a private key: 0x50 + logn. */
export const SK_HEADER = 0x50;
