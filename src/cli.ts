#!/usr/bin/env node
/**
 * TON Security Research Toolkit - CLI Interface
 *
 * Usage:
 *   npx ts-node src/cli.ts generate
 *   npx ts-node src/cli.ts validate --mnemonic "word1 word2 ..."
 *   npx ts-node src/cli.ts derive --mnemonic "word1 word2 ..."
 *   npx ts-node src/cli.ts scan --file addresses.txt
 */

import {
  generateMnemonic,
  validateMnemonicFormat,
  deriveKeyPair,
  deriveWalletAddress,
  deriveMultipleAddresses,
  batchValidateAndCheck
} from './crypto/mnemonic';
import {
  recoverMissingWords,
  substitutionAttack,
  generateAndCheckRandom
} from './crypto/recovery';
import { readFileSync, existsSync } from 'fs';

interface CliOptions {
  mnemonic?: string;
  file?: string;
  addresses?: string;
  depth?: string;
  workchain?: string;
  knownWords?: string;
  missingIndices?: string;
  iterations?: string;
  maxSubstitutions?: string;
  output?: string;
}

function parseArgs(argv: string[]): { command: string; options: CliOptions } {
  const args = argv.slice(2);
  const command = args[0] || 'help';
  const options: CliOptions = {};

  for (let i = 1; i < args.length; i++) {
    const arg = args[i];
    if (arg.startsWith('--')) {
      const [key, value] = arg.slice(2).split('=');
      if (value !== undefined) {
        (options as any)[key] = value;
      } else if (i + 1 < args.length && !args[i + 1].startsWith('--')) {
        (options as any)[key] = args[++i];
      } else {
        (options as any)[key] = 'true';
      }
    }
  }

  return { command, options };
}

function showHelp() {
  console.log(`
TON Security Research Toolkit - CLI

Commands:
  generate                    Generate a new 24-word mnemonic
  validate                    Validate a mnemonic phrase
  derive                      Derive wallet address from mnemonic
  scan                        Scan multiple derivation paths
  check                       Check mnemonic against target addresses
  recover-missing            Attempt to recover missing words
  substitute                 Perform word substitution attack
  test-collisions            Test random mnemonics for collisions
  serve                      Start the HTTP API server

Options:
  --mnemonic="word1 word2 ..."   Mnemonic phrase (space-separated)
  --file=<path>                  File containing target addresses
  --addresses="addr1,addr2"      Comma-separated target addresses
  --depth=<number>               Derivation depth (default: 10)
  --workchain=<number>           Workchain ID (default: 0)
  --knownWords="word1,word2"     Known words for recovery
  --missingIndices="0,5,12"      Indices of missing words
  --iterations=<number>          Iterations for collision test
  --maxSubstitutions=<number>    Max substitutions (default: 1)
  --output=<path>                Output file for results
`);
}

async function cmdGenerate(options: CliOptions) {
  const mnemonic = await generateMnemonic(24);
  console.log('Generated mnemonic:');
  console.log(mnemonic.join(' '));
  if (options.output) {
    const fs = await import('fs/promises');
    await fs.writeFile(options.output, mnemonic.join(' '));
    console.log(`Saved to ${options.output}`);
  }
}

async function cmdValidate(options: CliOptions) {
  if (!options.mnemonic) {
    console.error('Error: --mnemonic is required');
    process.exit(1);
  }
  const words = options.mnemonic.trim().split(/\s+/);
  console.log(`Validating ${words.length} words...`);
  const result = await validateMnemonicFormat(words);
  console.log(JSON.stringify({ valid: result.isValid, ...(result.reason && { reason: result.reason }) }, null, 2));
}

async function cmdDerive(options: CliOptions) {
  if (!options.mnemonic) {
    console.error('Error: --mnemonic is required');
    process.exit(1);
  }
  const words = options.mnemonic.trim().split(/\s+/);
  const workchain = parseInt(options.workchain || '0', 10);

  console.log('Mnemonic:', words.join(' '));
  const valid = await validateMnemonicFormat(words);
  if (!valid.isValid) {
    console.error('Invalid mnemonic:', valid.reason);
    process.exit(1);
  }

  const keyPair = await deriveKeyPair(words);
  const address = await deriveWalletAddress(keyPair.publicKey, workchain);

  console.log('\nDerived wallet:');
  console.log('  Address:', address);
  console.log('  Public Key:', keyPair.publicKey.toString('hex'));
  console.log('  Workchain:', workchain);
  console.log('  Path: m/44\'/607\'/0\'/0/0');
}

async function cmdScan(options: CliOptions) {
  if (!options.mnemonic) {
    console.error('Error: --mnemonic is required');
    process.exit(1);
  }
  const words = options.mnemonic.trim().split(/\s+/);
  const depth = Math.min(parseInt(options.depth || '10', 10), 100);
  const workchain = parseInt(options.workchain || '0', 10);

  console.log(`Scanning ${depth} derivation paths...`);
  const results = await deriveMultipleAddresses(words, 0, depth, workchain);

  console.log(`\nFound ${results.length} addresses:`);
  for (const r of results) {
    console.log(`  ${r.derivationPath} -> ${r.address}`);
  }

  if (options.output) {
    const fs = await import('fs/promises');
    const lines = results.map(r => `${r.derivationPath},${r.address},${r.publicKey}`);
    await fs.writeFile(options.output, lines.join('\n'));
    console.log(`\nSaved to ${options.output}`);
  }
}

async function loadTargets(options: CliOptions): Promise<string[]> {
  let targets: string[] = [];

  if (options.file && existsSync(options.file)) {
    const content = readFileSync(options.file, 'utf8');
    targets = content.split('\n').map(a => a.trim()).filter(a => a.length > 0);
  }

  if (options.addresses) {
    targets.push(...options.addresses.split(',').map(a => a.trim()));
  }

  return [...new Set(targets)].filter(Boolean);
}

async function cmdCheck(options: CliOptions) {
  if (!options.mnemonic) {
    console.error('Error: --mnemonic is required');
    process.exit(1);
  }
  const words = options.mnemonic.trim().split(/\s+/);
  const targets = await loadTargets(options);
  const depth = parseInt(options.depth || '5', 10);

  if (targets.length === 0) {
    console.error('Error: No target addresses specified. Use --file or --addresses');
    process.exit(1);
  }

  console.log(`Checking against ${targets.length} target(s)...`);
  const derivations = await deriveMultipleAddresses(words, 0, depth);
  const matches = derivations.filter(d => targets.some(t => d.address.trim().toLowerCase() === t.trim().toLowerCase()));

  console.log(`\nChecked ${derivations.length} paths, ${matches.length} match(es):`);
  for (const m of matches) {
    console.log(`  MATCH: ${m.derivationPath} -> ${m.address}`);
  }

  if (matches.length === 0) {
    console.log('  No matches found');
  }
}

async function cmdRecoverMissing(options: CliOptions) {
  const targets = await loadTargets(options);
  if (targets.length === 0) {
    console.error('Error: No target addresses specified');
    process.exit(1);
  }

  if (!options.knownWords || !options.missingIndices) {
    console.error('Error: --knownWords and --missingIndices are required');
    process.exit(1);
  }

  const knownWords = options.knownWords.split(',').map(w => w.trim());
  const missingIndices = options.missingIndices.split(',').map(i => parseInt(i.trim(), 10));

  console.log(`Attempting recovery with ${knownWords.length} known words, ${missingIndices.length} missing...`);
  console.log('This may take a very long time depending on missing word count.');

  const result = await recoverMissingWords({
    targetAddresses: targets,
    knownWords,
    missingIndices,
    maxThreads: 1
  });

  console.log('\nResult:');
  console.log(JSON.stringify(result, null, 2));
}

async function cmdSubstitute(options: CliOptions) {
  if (!options.mnemonic) {
    console.error('Error: --mnemonic is required');
    process.exit(1);
  }
  const targets = await loadTargets(options);
  if (targets.length === 0) {
    console.error('Error: No target addresses specified');
    process.exit(1);
  }

  const words = options.mnemonic.trim().split(/\s+/);
  const maxSubstitutions = Math.min(parseInt(options.maxSubstitutions || '1', 10), 2);

  console.log(`Running substitution attack (max ${maxSubstitutions} substitutions)...`);
  const result = await substitutionAttack(words, targets, undefined, maxSubstitutions);

  console.log('\nResult:');
  console.log(JSON.stringify(result, null, 2));
}

async function cmdTestCollisions(options: CliOptions) {
  const targets = await loadTargets(options);
  if (targets.length === 0) {
    console.error('Error: No target addresses specified');
    process.exit(1);
  }

  const iterations = Math.min(parseInt(options.iterations || '100', 10), 10000);
  console.log(`Testing ${iterations} random mnemonics for collisions...`);

  const result = await generateAndCheckRandom(targets, iterations);
  console.log('\nResult:');
  console.log(JSON.stringify(result, null, 2));
}

async function main() {
  const { command, options } = parseArgs(process.argv);

  switch (command) {
    case 'generate':
      await cmdGenerate(options);
      break;
    case 'validate':
      await cmdValidate(options);
      break;
    case 'derive':
      await cmdDerive(options);
      break;
    case 'scan':
      await cmdScan(options);
      break;
    case 'check':
      await cmdCheck(options);
      break;
    case 'recover-missing':
      await cmdRecoverMissing(options);
      break;
    case 'substitute':
      await cmdSubstitute(options);
      break;
    case 'test-collisions':
      await cmdTestCollisions(options);
      break;
    case 'serve':
      await import('./api/server');
      break;
    default:
      showHelp();
      process.exit(command === 'help' ? 0 : 1);
  }
}

main().catch(err => {
  console.error('Fatal error:', err);
  process.exit(1);
});
