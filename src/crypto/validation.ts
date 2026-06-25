/**
 * TON Address Validation and Utilities
 *
 * Provides robust validation, parsing, and formatting for TON wallet
 * and smart-contract addresses. Essential preprocessing for any
 * brute-force or auditing pipeline.
 */

export type TonAddressType = "bounceable" | "nonBounceable";
export type TonAddressFormat = "base64" | "hex" | "raw";

const BASE64_ALPHABET =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE64_URL_ALPHABET =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/**
 * CRC-16 implementation for TON address checksums
 */
function crc16(data: Uint8Array | Buffer): number {
  let crc = 0x0000;
  for (const byte of data) {
    crc ^= byte << 8;
    for (let i = 0; i < 8; i++) {
      crc = crc & 0x8000 ? (crc << 1) ^ 0x1021 : crc << 1;
      crc &= 0xffff;
    }
  }
  return crc;
}

/**
 * Base64 decode accepting both standard and URL-safe alphabets
 */
function base64Decode(str: string): Buffer {
  // Padding normalization
  str = str.padEnd(str.length + ((4 - (str.length % 4)) % 4), "=");
  return Buffer.from(str, "base64");
}

/**
 * Base64 encode with URL-safe alphabet (no padding)
 */
function base64UrlEncode(buf: Buffer): string {
  return buf
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

const ADDRESS_TAG_BOUNCEABLE = 0x11;
const ADDRESS_TAG_NON_BOUNCEABLE = 0x51;

/**
 * Parsed TON address components
 */
export interface ParsedTonAddress {
  raw: string;
  workchainId: number;
  accountId: string; // hex without 0x
  base64: string;
  bounceable: boolean;
  urlSafe: boolean;
}

/**
 * Detect if a string is likely a TON address
 */
export function looksLikeTonAddress(addr: string): boolean {
  if (typeof addr !== "string") return false;
  addr = addr.trim();
  // Base64 user-friendly addresses (24 or 36 chars roughly)
  if (/^[A-Za-z0-9_-]{36,48}$/.test(addr)) return true;
  // Raw form: <workchain>:<hex>
  if (/^-?\d+:[0-9a-fA-F]{64}$/.test(addr)) return true;
  return false;
}

/**
 * Parse a TON user-friendly or raw address
 */
export function parseTonAddress(addr: string): ParsedTonAddress {
  addr = addr.trim();

  // Raw format: <workchain>:<hex>
  if (/^-?\d+:[0-9a-fA-F]{64}$/.test(addr)) {
    const [wcStr, hex] = addr.split(":");
    const workchainId = parseInt(wcStr, 10);
    return {
      raw: addr,
      workchainId,
      accountId: hex.toLowerCase(),
      base64: encodeUserFriendly(workchainId, Buffer.from(hex, "hex"), true, true),
      bounceable: true,
      urlSafe: true,
    };
  }

  // Base64 format
  const buf = base64Decode(addr);
  if (buf.length !== 36) {
    throw new Error(
      `Invalid base64 address length: expected 36, got ${buf.length}`
    );
  }

  const tag = buf[0];
  const urlSafe = addr.includes("-") || addr.includes("_");
  const bounceable = tag === ADDRESS_TAG_BOUNCEABLE;

  const workchainId =
    tag === ADDRESS_TAG_BOUNCEABLE || tag === ADDRESS_TAG_NON_BOUNCEABLE
      ? buf.readInt8(1)
      : (() => {
          throw new Error(`Unknown address tag: 0x${tag.toString(16)}`);
        })();

  const accountId = buf.slice(2, 2 + 32).toString("hex").toLowerCase();
  const expectedCrc = buf.readUInt16BE(34);

  // Validate checksum
  const withoutCrc = buf.slice(0, 34);
  if (crc16(withoutCrc) !== expectedCrc) {
    throw new Error(
      "Address checksum verification failed"
    );
  }

  // Re-encode for canonical forms
  const canonicalUrlSafe = encodeUserFriendly(
    workchainId,
    buf.slice(2, 34),
    true,
    true
  );
  const canonicalNonUrlSafe = encodeUserFriendly(
    workchainId,
    buf.slice(2, 34),
    true,
    false
  );
  const canonicalNonBounceable = encodeUserFriendly(
    workchainId,
    buf.slice(2, 34),
    false,
    true
  );

  return {
    raw: `${workchainId}:${accountId}`,
    workchainId,
    accountId,
    base64: canonicalUrlSafe,
    bounceable,
    urlSafe,
  };
}

/**
 * Encode TON user-friendly address from components
 */
function encodeUserFriendly(
  workchainId: number,
  accountId: Buffer,
  bounceable: boolean,
  urlSafe: boolean
): string {
  const tag = bounceable ? ADDRESS_TAG_BOUNCEABLE : ADDRESS_TAG_NON_BOUNCEABLE;
  const buf = Buffer.alloc(36);
  buf[0] = tag;
  buf.writeInt8(workchainId, 1);
  accountId.copy(buf, 2);
  const crc = crc16(buf.slice(0, 34));
  buf.writeUInt16BE(crc, 34);
  const base64 = buf.toString("base64");
  if (urlSafe) {
    return base64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  return base64;
}

/**
 * Convert any TON address to raw format
 */
export function toRawAddress(addr: string): string {
  return parseTonAddress(addr).raw;
}

/**
 * Convert any TON address to a URL-safe bounceable base64 address
 */
export function toUserFriendlyAddress(
  addr: string,
  bounceable = true
): string {
  const parsed = parseTonAddress(addr);
  return encodeUserFriendly(
    parsed.workchainId,
    Buffer.from(parsed.accountId, "hex"),
    bounceable,
    true
  );
}

/**
 * Normalize a list of addresses to raw form for comparison.
 */
export function normalizeAddresses(addresses: string[]): string[] {
  return addresses.map((a) => toRawAddress(a));
}

/**
 * Deduplicate and validate a list of target addresses.
 */
export function sanitizeTargetAddresses(addresses: string[]): {
  valid: ParsedTonAddress[];
  invalid: string[];
} {
  const valid: ParsedTonAddress[] = [];
  const invalid: string[] = [];
  const seen = new Set<string>();

  for (const addr of addresses) {
    try {
      const parsed = parseTonAddress(addr);
      if (seen.has(parsed.raw)) continue;
      seen.add(parsed.raw);
      valid.push(parsed);
    } catch {
      invalid.push(addr);
    }
  }

  return { valid, invalid };
}

/**
 * Utility: Extract workchain ID from address string
 */
export function getWorkchain(addr: string): number {
  return parseTonAddress(addr).workchainId;
}

/**
 * Utility: Check whether address is a basechain (masterchain = -1, basechain = 0)
 */
export function isBasechain(addr: string): boolean {
  return getWorkchain(addr) === 0;
}

/**
 * Validate a collection of target addresses, throwing on any failure.
 */
export function assertValidTargets(targets: string[]): ParsedTonAddress[] {
  const { valid, invalid } = sanitizeTargetAddresses(targets);
  if (invalid.length > 0) {
    throw new Error(
      `Invalid target address(es): ${invalid.join(", ")}`
    );
  }
  if (valid.length === 0) {
    throw new Error("No valid target addresses provided.");
  }
  return valid;
}
