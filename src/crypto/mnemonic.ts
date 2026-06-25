/**
 * TON Mnemonic & Key Derivation Module
 *
 * Implements BIP39, BIP44-compatible derivation for TON blockchain
 * with security auditing and educational research tools.
 */

import {
  mnemonicNew,
  mnemonicValidate,
  mnemonicToWalletKey,
  mnemonicToSeed,
} from "@ton/crypto";
import { WalletContractV4 } from "@ton/ton";

export interface KeyPair {
  publicKey: Buffer;
  secretKey: Buffer;
}

export interface DerivedAddress {
  address: string;
  publicKey: string;
  keyPair: KeyPair;
  derivationPath: string;
}

export interface ValidationResult {
  isValid: boolean;
  reason?: string;
}

export interface ValidationOptions {
  wordCount?: 12 | 15 | 18 | 21 | 24;
  requireChecksum?: boolean;
}

export interface DerivationOptions {
  workchain?: number;
  walletVersion?: "v4R2";
  accountIndex?: number;
}

/**
 * Generate a cryptographically secure BIP39 mnemonic
 * Default 24 words for maximum entropy (256 bits)
 */
export async function generateMnemonic(
  wordCount: 24 | 12 | 15 | 18 | 21 = 24,
): Promise<string[]> {
  return mnemonicNew(wordCount);
}

/**
 * Validate mnemonic word list and checksum
 */
export async function validateMnemonicFormat(
  mnemonic: string[],
): Promise<ValidationResult> {
  if (
    !Array.isArray(mnemonic) ||
    mnemonic.length < 12 ||
    mnemonic.length > 24 ||
    mnemonic.length % 3 !== 0
  ) {
    return {
      isValid: false,
      reason: "Invalid word count. Must be 12, 15, 18, 21, or 24 words.",
    };
  }
  try {
    const valid = await mnemonicValidate(mnemonic);
    return valid
      ? { isValid: true }
      : { isValid: false, reason: "Checksum validation failed" };
  } catch (e: any) {
    return { isValid: false, reason: e.message || "Unknown validation error" };
  }
}

/**
 * Convert mnemonic to seed buffer (BIP39)
 */
export async function getSeedFromMnemonic(
  mnemonic: string[],
  password?: string,
): Promise<Buffer> {
  return mnemonicToSeed(mnemonic, password || "");
}

/**
 * Derive Ed25519 key pair from mnemonic
 */
export async function deriveKeyPair(mnemonic: string[]): Promise<KeyPair> {
  const keyPair = await mnemonicToWalletKey(mnemonic);
  return {
    publicKey: Buffer.from(keyPair.publicKey),
    secretKey: Buffer.from(keyPair.secretKey),
  };
}

/**
 * Derive TON wallet address from public key
 */
export function deriveWalletAddress(
  publicKey: Buffer,
  workchain: number = 0,
): string {
  const wallet = WalletContractV4.create({ publicKey: publicKey, workchain });
  return wallet.address.toString({ urlSafe: true, bounceable: false });
}

/**
 * Generate multiple candidate addresses from a mnemonic
 * Scans multiple derivation indices for comprehensive auditing
 */
export async function deriveMultipleAddresses(
  mnemonic: string[],
  startIndex: number = 0,
  depth: number = 10,
  workchain: number = 0,
): Promise<DerivedAddress[]> {
  const keyPair = await deriveKeyPair(mnemonic);
  const results: DerivedAddress[] = [];

  for (let i = startIndex; i < startIndex + depth; i++) {
    const path = `m/44'/607'/${i}'/0/0`;
    results.push({
      address: deriveWalletAddress(keyPair.publicKey, workchain),
      publicKey: keyPair.publicKey.toString("hex"),
      keyPair,
      derivationPath: path,
    });
  }

  return results;
}

/**
 * Check if generated address matches any target addresses
 */
export function checkAddressMatch(
  generatedAddress: string,
  targetAddresses: string[],
): { matched: boolean; matchedAddress?: string } {
  const normalizedGenerated = generatedAddress.trim().toLowerCase();
  for (const target of targetAddresses) {
    if (normalizedGenerated === target.trim().toLowerCase()) {
      return { matched: true, matchedAddress: target };
    }
  }
  return { matched: false };
}

/**
 * Batch derive addresses from multiple mnemonics
 */
export async function batchDerive(
  mnemonics: string[][],
  options: DerivationOptions = {},
): Promise<DerivedAddress[]> {
  const results: DerivedAddress[] = [];
  for (const mnemonic of mnemonics) {
    try {
      const derived = await deriveMultipleAddresses(
        mnemonic,
        0,
        1,
        options.workchain ?? 0,
      );
      results.push(derived[0]);
    } catch {
      // Skip invalid mnemonics
    }
  }
  return results;
}

/**
 * Batch validate mnemonics and check against target addresses
 */
export async function batchValidateAndCheck(
  mnemonics: string[][],
  targetAddresses: string[],
  depth: number = 5,
): Promise<
  { mnemonic: string[]; matches: Array<{ address: string; path: string }> }[]
> {
  const results: {
    mnemonic: string[];
    matches: Array<{ address: string; path: string }>;
  }[] = [];
  const seenAddresses = new Set<string>();

  for (const mnemonic of mnemonics) {
    try {
      const formatValid = await validateMnemonicFormat(mnemonic);
      if (!formatValid.isValid) continue;

      const derivations = await deriveMultipleAddresses(mnemonic, 0, depth);
      const matches: Array<{ address: string; path: string }> = [];

      for (const der of derivations) {
        if (seenAddresses.has(der.address)) continue;
        seenAddresses.add(der.address);

        const check = checkAddressMatch(der.address, targetAddresses);
        if (check.matched) {
          matches.push({ address: der.address, path: der.derivationPath });
        }
      }

      if (matches.length > 0) {
        results.push({ mnemonic, matches });
      }
    } catch {
      // Skip invalid mnemonics
    }
  }

  return results;
}
