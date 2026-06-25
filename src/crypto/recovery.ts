/**
 * Bounded mnemonic recovery helpers for authorized TON wallet audits.
 *
 * The functions in this module intentionally yield back to the event loop
 * during large searches so the HTTP API stays responsive.
 */

import { wordlists } from "bip39";
import {
  deriveMultipleAddresses,
  generateMnemonic,
  validateMnemonicFormat,
} from "./mnemonic";
import { toRawAddress } from "./validation";

type WordCount = 12 | 15 | 18 | 21 | 24;

const VALID_WORD_COUNTS = new Set<number>([12, 15, 18, 21, 24]);
const DEFAULT_MAX_CANDIDATES = 100_000;
const DEFAULT_DEPTH = 5;
const YIELD_EVERY = 1_000;

export interface RecoveryMatch {
  mnemonic: string[];
  address: string;
  path: string;
  matchedAddress: string;
  publicKey: string;
}

export interface RecoveryResult {
  found: boolean;
  attempts: number;
  validCandidates: number;
  matches: RecoveryMatch[];
  exhausted: boolean;
  durationMs: number;
  searchedCandidates?: number;
  totalCandidates?: number;
  message?: string;
}

export interface RecoverMissingWordsOptions {
  knownWords: string[];
  missingIndices: number[];
  targetAddresses: string[];
  totalWords?: WordCount;
  depth?: number;
  workchain?: number;
  wordlist?: string[];
  maxCandidates?: number;
  maxThreads?: number;
  stopOnFirst?: boolean;
}

export interface SubstitutionAttackOptions {
  depth?: number;
  workchain?: number;
  maxCandidates?: number;
  stopOnFirst?: boolean;
}

export interface RandomCheckOptions {
  wordCount?: WordCount;
  depth?: number;
  workchain?: number;
  stopOnFirst?: boolean;
}

interface TargetLookup {
  byNormalizedAddress: Map<string, string>;
}

function getWordlist(customWordlist?: string[]): string[] {
  const source = customWordlist?.length
    ? customWordlist
    : wordlists.english;

  if (Array.isArray(source) && source.length > 0) {
    return [...new Set(source.map((word) => word.trim()).filter(Boolean))];
  }

  return Array.from({ length: 2048 }, (_, index) =>
    `word${index.toString().padStart(4, "0")}`,
  );
}

function normalizeAddressForCompare(address: string): string {
  try {
    return toRawAddress(address).toLowerCase();
  } catch {
    return address.trim().toLowerCase();
  }
}

function buildTargetLookup(targetAddresses: string[]): TargetLookup {
  if (!Array.isArray(targetAddresses) || targetAddresses.length === 0) {
    throw new Error("At least one target address is required.");
  }

  const byNormalizedAddress = new Map<string, string>();
  for (const address of targetAddresses) {
    const cleanAddress = String(address).trim();
    if (!cleanAddress) continue;
    byNormalizedAddress.set(normalizeAddressForCompare(cleanAddress), cleanAddress);
  }

  if (byNormalizedAddress.size === 0) {
    throw new Error("At least one non-empty target address is required.");
  }

  return { byNormalizedAddress };
}

function clampPositiveInteger(value: number | undefined, fallback: number): number {
  if (!Number.isFinite(value) || value === undefined) return fallback;
  return Math.max(1, Math.floor(value));
}

function boundedProduct(factors: number[]): number {
  let total = 1;
  for (const factor of factors) {
    if (total > Number.MAX_SAFE_INTEGER / factor) {
      return Number.MAX_SAFE_INTEGER;
    }
    total *= factor;
  }
  return total;
}

function boundedPower(base: number, exponent: number): number {
  return boundedProduct(Array.from({ length: exponent }, () => base));
}

function chooseCount(n: number, k: number): number {
  if (k < 0 || k > n) return 0;
  if (k === 0 || k === n) return 1;
  const size = Math.min(k, n - k);
  let result = 1;
  for (let i = 1; i <= size; i++) {
    result = (result * (n - size + i)) / i;
    if (result >= Number.MAX_SAFE_INTEGER) return Number.MAX_SAFE_INTEGER;
  }
  return Math.floor(result);
}

async function yieldToEventLoop(): Promise<void> {
  await new Promise<void>((resolve) => setImmediate(resolve));
}

function normalizeWordCount(totalWords: number): WordCount {
  if (!VALID_WORD_COUNTS.has(totalWords)) {
    throw new Error("Mnemonic length must be 12, 15, 18, 21, or 24 words.");
  }
  return totalWords as WordCount;
}

function buildMissingWordsTemplate(
  knownWords: string[],
  missingIndices: number[],
  totalWords?: WordCount,
): { template: Array<string | null>; missingIndices: number[]; totalWords: WordCount } {
  if (!Array.isArray(knownWords) || knownWords.length === 0) {
    throw new Error("knownWords must contain the known mnemonic words.");
  }

  const normalizedMissingIndices = [...new Set(missingIndices)]
    .map((index) => {
      if (!Number.isInteger(index)) {
        throw new Error("missingIndices must contain integer positions.");
      }
      return index;
    })
    .sort((a, b) => a - b);

  if (normalizedMissingIndices.length === 0) {
    throw new Error("At least one missing index is required.");
  }

  const inferredTotalWords = totalWords ?? knownWords.length + normalizedMissingIndices.length;
  const normalizedTotalWords = normalizeWordCount(inferredTotalWords);

  const outOfRangeIndex = normalizedMissingIndices.find(
    (index) => index < 0 || index >= normalizedTotalWords,
  );
  if (outOfRangeIndex !== undefined) {
    throw new Error(
      `Missing index ${outOfRangeIndex} is outside the ${normalizedTotalWords}-word mnemonic.`,
    );
  }

  const template: Array<string | null> = Array.from(
    { length: normalizedTotalWords },
    () => null,
  );
  const missingSet = new Set(normalizedMissingIndices);

  if (knownWords.length === normalizedTotalWords) {
    for (let index = 0; index < normalizedTotalWords; index++) {
      template[index] = missingSet.has(index) ? null : knownWords[index].trim();
    }
    return {
      template,
      missingIndices: normalizedMissingIndices,
      totalWords: normalizedTotalWords,
    };
  }

  const expectedKnownWordCount = normalizedTotalWords - normalizedMissingIndices.length;
  if (knownWords.length !== expectedKnownWordCount) {
    throw new Error(
      `Expected ${expectedKnownWordCount} known words for a ${normalizedTotalWords}-word mnemonic with ${normalizedMissingIndices.length} missing word(s).`,
    );
  }

  let knownWordCursor = 0;
  for (let index = 0; index < normalizedTotalWords; index++) {
    if (missingSet.has(index)) continue;
    template[index] = knownWords[knownWordCursor++].trim();
  }

  return {
    template,
    missingIndices: normalizedMissingIndices,
    totalWords: normalizedTotalWords,
  };
}

function candidateFromMissingIndex(
  template: Array<string | null>,
  missingIndices: number[],
  wordlist: string[],
  candidateIndex: number,
): string[] {
  const candidate = template.map((word) => word ?? "");
  let remaining = candidateIndex;

  for (const missingIndex of missingIndices) {
    const wordIndex = remaining % wordlist.length;
    remaining = Math.floor(remaining / wordlist.length);
    candidate[missingIndex] = wordlist[wordIndex];
  }

  return candidate;
}

function* positionCombinations(
  length: number,
  size: number,
  start = 0,
  prefix: number[] = [],
): Generator<number[]> {
  if (prefix.length === size) {
    yield [...prefix];
    return;
  }

  const remaining = size - prefix.length;
  for (let index = start; index <= length - remaining; index++) {
    prefix.push(index);
    yield* positionCombinations(length, size, index + 1, prefix);
    prefix.pop();
  }
}

async function findCandidateMatches(
  mnemonic: string[],
  targetLookup: TargetLookup,
  depth: number,
  workchain: number,
): Promise<RecoveryMatch[]> {
  const derivations = await deriveMultipleAddresses(mnemonic, 0, depth, workchain);
  const matches: RecoveryMatch[] = [];
  const seenPaths = new Set<string>();

  for (const derivation of derivations) {
    const normalizedAddress = normalizeAddressForCompare(derivation.address);
    const matchedAddress = targetLookup.byNormalizedAddress.get(normalizedAddress);
    if (!matchedAddress) continue;

    const matchKey = `${derivation.derivationPath}:${derivation.address}`;
    if (seenPaths.has(matchKey)) continue;
    seenPaths.add(matchKey);

    matches.push({
      mnemonic,
      address: derivation.address,
      path: derivation.derivationPath,
      matchedAddress,
      publicKey: derivation.publicKey,
    });
  }

  return matches;
}

async function validateAndMatchCandidate(
  mnemonic: string[],
  targetLookup: TargetLookup,
  depth: number,
  workchain: number,
): Promise<{ valid: boolean; matches: RecoveryMatch[] }> {
  const validation = await validateMnemonicFormat(mnemonic);
  if (!validation.isValid) {
    return { valid: false, matches: [] };
  }

  return {
    valid: true,
    matches: await findCandidateMatches(mnemonic, targetLookup, depth, workchain),
  };
}

export async function recoverMissingWords(
  options: RecoverMissingWordsOptions,
): Promise<RecoveryResult> {
  const startedAt = Date.now();
  const wordlist = getWordlist(options.wordlist);
  const targetLookup = buildTargetLookup(options.targetAddresses);
  const depth = clampPositiveInteger(options.depth, DEFAULT_DEPTH);
  const workchain = Number.isInteger(options.workchain) ? options.workchain! : 0;
  const maxCandidates = clampPositiveInteger(
    options.maxCandidates,
    DEFAULT_MAX_CANDIDATES,
  );
  const stopOnFirst = options.stopOnFirst ?? true;
  const { template, missingIndices } = buildMissingWordsTemplate(
    options.knownWords,
    options.missingIndices,
    options.totalWords,
  );

  const totalCandidates = boundedPower(wordlist.length, missingIndices.length);
  const searchedCandidates = Math.min(totalCandidates, maxCandidates);
  const matches: RecoveryMatch[] = [];
  let attempts = 0;
  let validCandidates = 0;

  for (let candidateIndex = 0; candidateIndex < searchedCandidates; candidateIndex++) {
    if (attempts > 0 && attempts % YIELD_EVERY === 0) {
      await yieldToEventLoop();
    }

    attempts++;
    const candidate = candidateFromMissingIndex(
      template,
      missingIndices,
      wordlist,
      candidateIndex,
    );
    const result = await validateAndMatchCandidate(
      candidate,
      targetLookup,
      depth,
      workchain,
    );

    if (result.valid) validCandidates++;
    if (result.matches.length > 0) {
      matches.push(...result.matches);
      if (stopOnFirst) break;
    }
  }

  return {
    found: matches.length > 0,
    attempts,
    validCandidates,
    matches,
    exhausted: attempts >= totalCandidates,
    durationMs: Date.now() - startedAt,
    searchedCandidates,
    totalCandidates,
    message:
      attempts < totalCandidates && matches.length === 0
        ? "Search stopped at maxCandidates before exhausting the full space."
        : undefined,
  };
}

export async function substitutionAttack(
  mnemonic: string[],
  targetAddresses: string[],
  wordlist?: string[],
  maxSubstitutions = 1,
  options: SubstitutionAttackOptions = {},
): Promise<RecoveryResult> {
  const startedAt = Date.now();
  if (!Array.isArray(mnemonic) || mnemonic.length === 0) {
    throw new Error("mnemonic must contain words to test.");
  }

  const words = mnemonic.map((word) => word.trim());
  const candidateWordlist = getWordlist(wordlist);
  const targetLookup = buildTargetLookup(targetAddresses);
  const substitutionDepth = Math.max(1, Math.min(Math.floor(maxSubstitutions), 2));
  const maxCandidates = clampPositiveInteger(
    options.maxCandidates,
    DEFAULT_MAX_CANDIDATES,
  );
  const depth = clampPositiveInteger(options.depth, DEFAULT_DEPTH);
  const workchain = Number.isInteger(options.workchain) ? options.workchain! : 0;
  const stopOnFirst = options.stopOnFirst ?? true;

  let totalCandidates = 0;
  for (let size = 1; size <= substitutionDepth; size++) {
    const positionCount = chooseCount(words.length, size);
    const replacementCount = boundedPower(candidateWordlist.length, size);
    totalCandidates = Math.min(
      Number.MAX_SAFE_INTEGER,
      totalCandidates + boundedProduct([positionCount, replacementCount]),
    );
  }

  const matches: RecoveryMatch[] = [];
  let attempts = 0;
  let validCandidates = 0;

  for (
    let size = 1;
    size <= substitutionDepth && attempts < maxCandidates;
    size++
  ) {
    for (const positions of positionCombinations(words.length, size)) {
      const replacementCombos = boundedPower(candidateWordlist.length, size);

      for (
        let replacementIndex = 0;
        replacementIndex < replacementCombos && attempts < maxCandidates;
        replacementIndex++
      ) {
        const candidate = [...words];
        let remaining = replacementIndex;
        let changed = false;

        for (const position of positions) {
          const replacementWord = candidateWordlist[remaining % candidateWordlist.length];
          remaining = Math.floor(remaining / candidateWordlist.length);
          if (candidate[position] !== replacementWord) changed = true;
          candidate[position] = replacementWord;
        }

        if (!changed) continue;
        if (attempts > 0 && attempts % YIELD_EVERY === 0) {
          await yieldToEventLoop();
        }

        attempts++;
        const result = await validateAndMatchCandidate(
          candidate,
          targetLookup,
          depth,
          workchain,
        );

        if (result.valid) validCandidates++;
        if (result.matches.length > 0) {
          matches.push(...result.matches);
          if (stopOnFirst) {
            return {
              found: true,
              attempts,
              validCandidates,
              matches,
              exhausted: false,
              durationMs: Date.now() - startedAt,
              searchedCandidates: attempts,
              totalCandidates,
            };
          }
        }
      }
    }
  }

  return {
    found: matches.length > 0,
    attempts,
    validCandidates,
    matches,
    exhausted: attempts >= totalCandidates,
    durationMs: Date.now() - startedAt,
    searchedCandidates: Math.min(attempts, maxCandidates),
    totalCandidates,
    message:
      attempts < totalCandidates && matches.length === 0
        ? "Search stopped at maxCandidates before exhausting the full space."
        : undefined,
  };
}

export async function generateAndCheckRandom(
  targetAddresses: string[],
  iterations = 100,
  options: RandomCheckOptions = {},
): Promise<RecoveryResult> {
  const startedAt = Date.now();
  const targetLookup = buildTargetLookup(targetAddresses);
  const attemptsToRun = clampPositiveInteger(iterations, 100);
  const wordCount = options.wordCount ?? 24;
  const depth = clampPositiveInteger(options.depth, 1);
  const workchain = Number.isInteger(options.workchain) ? options.workchain! : 0;
  const stopOnFirst = options.stopOnFirst ?? true;
  const matches: RecoveryMatch[] = [];
  let attempts = 0;
  let validCandidates = 0;

  for (let index = 0; index < attemptsToRun; index++) {
    if (attempts > 0 && attempts % YIELD_EVERY === 0) {
      await yieldToEventLoop();
    }

    attempts++;
    const mnemonic = await generateMnemonic(wordCount);
    const result = await validateAndMatchCandidate(
      mnemonic,
      targetLookup,
      depth,
      workchain,
    );

    if (result.valid) validCandidates++;
    if (result.matches.length > 0) {
      matches.push(...result.matches);
      if (stopOnFirst) break;
    }
  }

  return {
    found: matches.length > 0,
    attempts,
    validCandidates,
    matches,
    exhausted: attempts >= attemptsToRun,
    durationMs: Date.now() - startedAt,
    searchedCandidates: attempts,
    totalCandidates: attemptsToRun,
  };
}
