/**
 * Challenge game: find the password of one toy account by testing a word list on one
 * encrypted login message.
 *
 * Every game creates a new realm on the lab's own toy KDC, with four invented accounts whose
 * passwords come from a public list of 100 weak ones. The student's program sees what the KDC
 * answers, or one login request that the owner of an account sent. Keys, encryption, decryption
 * and the KDC's rules are the lab's own code. Nothing here re-implements them.
 */

import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import wordList from '../../python/wordlist.txt?raw';
import { decryptAes256CtsHmacSha196 } from '../crypto/etype-aes256';
import { stringToKeyAes256 } from '../crypto/pbkdf2-string2key';
import { fromHex, hex } from '../crypto/simplified-profile';
import { KDC_ERR_PREAUTH_REQUIRED, KeyDistributionCenter } from '../principals/kdc';
import { asExchange } from '../protocols/kerberos-v5';

export type GuessingExercise = 'as-rep-roasting' | 'recorded-login';

/** Every password in the game is one of these. The Python kit reads the same file. */
export const WORDS: readonly string[] = wordList.trim().split(/\r?\n/);
export const ACCOUNT_COUNT = 4;
/** Login requests to the KDC in one game. */
export const REQUEST_LIMIT = 8;
/** Calls to info(), string_to_key() and decrypt() together. They ask the KDC nothing. */
export const FREE_CALL_LIMIT = 256;
/** Passwords or keys in one call. */
export const BATCH_LIMIT = 100;
export const PASSWORD_LIMIT = 64;
export const SALT_LIMIT = 128;
export const KEY_BYTES = 32;
export const KEY_USAGE_LIMIT = 1023;
/** The shortest ciphertext holds a 16-byte random start and a 12-byte check value. */
export const CIPHERTEXT_MIN = 28;
export const CIPHERTEXT_MAX = 512;

const TICKET_LIFETIME_MS = 8 * 60 * 60 * 1000;

/** RFC 4120 section 7.5.1 gives every kind of message its own key usage number. */
export const KEY_USAGE: Readonly<Record<GuessingExercise, number>> = {
  'as-rep-roasting': 3,
  'recorded-login': 1,
};

const MESSAGE_NAME: Readonly<Record<GuessingExercise, string>> = {
  'as-rep-roasting': 'login reply',
  'recorded-login': 'recorded login request',
};

/** The random choices of one game. */
export interface RealmPlan {
  readonly realm: string;
  readonly accounts: readonly string[];
  /** passwords[i] belongs to accounts[i]. */
  readonly passwords: readonly string[];
  /** The position of the account whose password the program must find. */
  readonly target: number;
}

/** What oracle.as_req() returns. Either `error` is null, or both ciphertexts are. */
export type LoginReply = {
  readonly error: string | null;
  readonly enc_part: Uint8Array | null;
  readonly ticket: Uint8Array | null;
};

/** The message that a password is tested on. */
export interface LoginMessage {
  readonly realm: string;
  readonly account: string;
  readonly keyUsage: number;
  readonly ciphertext: Uint8Array;
}

export interface GuessResult {
  readonly answer: string;
  readonly won: boolean;
  /** Login requests that the program sent, and how many of them the KDC refused. */
  readonly requests: number;
  readonly refused: number;
}

const randomHex = (length: number): string => hex(crypto.getRandomValues(new Uint8Array(length)));

/** A whole number from 0 to size - 1. Every value is equally likely (size is at most 256). */
function randomIndex(size: number): number {
  const usable = 256 - (256 % size);
  for (;;) {
    const byte = crypto.getRandomValues(new Uint8Array(1))[0]!;
    if (byte < usable) return byte % size;
  }
}

export function randomPlan(): RealmPlan {
  const names = new Set<string>();
  while (names.size < ACCOUNT_COUNT) names.add(`user-${randomHex(3)}`);
  const accounts = [...names];
  return {
    realm: `LAB-${randomHex(3).toUpperCase()}.EXAMPLE`,
    accounts,
    passwords: accounts.map(() => WORDS[randomIndex(WORDS.length)]!),
    target: randomIndex(accounts.length),
  };
}

/** The lab's own KDC with the four accounts. Only the first exercise leaves one of them open. */
async function openRealm(exercise: GuessingExercise, plan: RealmPlan): Promise<KeyDistributionCenter> {
  const kdc = new KeyDistributionCenter(plan.realm);
  await Promise.all(plan.accounts.map((account, index) =>
    kdc.registerUser(account, plan.passwords[index]!, {
      requirePreauth: exercise === 'recorded-login' || index !== plan.target,
    })));
  return kdc;
}

/** Send a login request without pre-authentication, as someone without the password can. */
async function requestLogin(kdc: KeyDistributionCenter, account: string): Promise<LoginReply> {
  try {
    const reply = await kdc.issueAsRep(account, randomHex(16), Date.now(), TICKET_LIFETIME_MS);
    return { error: null, enc_part: reply.encPartForClient, ticket: reply.tgt.cipher };
  } catch (error) {
    if (!(error instanceof Error) || !error.message.startsWith(KDC_ERR_PREAUTH_REQUIRED)) throw error;
    return { error: error.message, enc_part: null, ticket: null };
  }
}

/** The owner logs in with the lab's own client. Returns the encrypted time from the bytes on the network. */
async function recordLogin(kdc: KeyDistributionCenter, account: string, password: string): Promise<Uint8Array> {
  const { records } = await asExchange(kdc, account, password, Date.now());
  const request = JSON.parse(new TextDecoder().decode(fromHex(records[0]!.bytesHex))) as { padata: string };
  return fromHex(request.padata);
}

/** Try one key on one message. The result is null when the check value inside does not match. */
async function tryKey(key: Uint8Array, keyUsage: number, ciphertext: Uint8Array): Promise<Uint8Array | null> {
  try {
    return await decryptAes256CtsHmacSha196(key, keyUsage, ciphertext);
  } catch (error) {
    if (!(error instanceof Error) || error.message !== 'HMAC verification failed') throw error;
    return null;
  }
}

/** The win condition: the key made from this password decrypts the login message. */
export async function passwordDecrypts(password: string, message: LoginMessage): Promise<boolean> {
  const key = await stringToKeyAes256(password, `${message.realm}${message.account}`);
  return (await tryKey(key, message.keyUsage, message.ciphertext)) !== null;
}

/** Say in plain words what happened. */
export function explainGuess(
  result: GuessResult,
  exercise: GuessingExercise,
  account: string,
  password: string,
): { readonly title: string; readonly detail: string } {
  const message = `the ${MESSAGE_NAME[exercise]} of ${account}`;
  const requests = result.requests === 0
    ? ''
    : ` Login requests in this game: ${result.requests}. Refused by the KDC: ${result.refused}.`;
  if (result.won) {
    return {
      title: 'Password recovered',
      detail: `The key made from “${result.answer}” decrypts ${message}.${requests}`,
    };
  }
  if (!WORDS.includes(result.answer)) {
    return {
      title: 'This text is not on the word list',
      detail: `You returned “${result.answer}”. Every password in this game is on the list. The password of ${account} was “${password}”.${requests}`,
    };
  }
  return {
    title: 'Wrong password',
    detail: `The key made from “${result.answer}” does not decrypt ${message}. The password was “${password}”.${requests}`,
  };
}

function readText(value: unknown, name: string, limit: number): string {
  if (typeof value !== 'string' || value.length < 1 || value.length > limit) {
    throw new Error(`${name} must be text with 1 to ${limit} characters.`);
  }
  return value;
}

function checkBatch(list: readonly unknown[], method: string, things: string): void {
  if (list.length < 1 || list.length > BATCH_LIMIT) {
    throw new Error(`oracle.${method} takes 1 to ${BATCH_LIMIT} ${things} in one call, and you sent ${list.length}.`);
  }
}

function readAccount(argument: unknown, accounts: readonly string[]): string {
  if (typeof argument !== 'string') {
    throw new Error('oracle.as_req needs one account name as text, for example oracle.as_req(info["accounts"][0]).');
  }
  if (!accounts.includes(argument)) {
    throw new Error(`This realm has no account named “${argument.slice(0, 40)}”. Use a name from info["accounts"].`);
  }
  return argument;
}

function readStringToKey(argument: unknown): { readonly passwords: readonly string[]; readonly salt: string } {
  if (!Array.isArray(argument) || argument.length !== 2 || !Array.isArray(argument[0])) {
    throw new Error('oracle.string_to_key needs a list of passwords and then the salt: oracle.string_to_key(words, salt).');
  }
  const [passwords, salt] = argument as [unknown[], unknown];
  checkBatch(passwords, 'string_to_key', 'passwords');
  return {
    passwords: passwords.map((password) => readText(password, 'Each password', PASSWORD_LIMIT)),
    salt: readText(salt, 'The salt', SALT_LIMIT),
  };
}

function readDecrypt(argument: unknown): { readonly keys: readonly Uint8Array[]; readonly keyUsage: number; readonly ciphertext: Uint8Array } {
  if (!Array.isArray(argument) || argument.length !== 3 || !Array.isArray(argument[0])) {
    throw new Error('oracle.decrypt needs a list of keys, the key usage and the ciphertext: oracle.decrypt(keys, key_usage, ciphertext).');
  }
  const [keys, keyUsage, ciphertext] = argument as [unknown[], unknown, unknown];
  checkBatch(keys, 'decrypt', 'keys');
  if (!keys.every((key) => key instanceof Uint8Array && key.length === KEY_BYTES)) {
    throw new Error(`Each key must be ${KEY_BYTES} bytes, as oracle.string_to_key returns it.`);
  }
  if (typeof keyUsage !== 'number' || !Number.isInteger(keyUsage) || keyUsage < 1 || keyUsage > KEY_USAGE_LIMIT) {
    throw new Error(`The key usage must be a whole number from 1 to ${KEY_USAGE_LIMIT}.`);
  }
  if (ciphertext === null) {
    throw new Error('The ciphertext is None. The KDC sends no ciphertext when it refuses a request, so look at "error" in the reply first.');
  }
  if (!(ciphertext instanceof Uint8Array) || ciphertext.length < CIPHERTEXT_MIN || ciphertext.length > CIPHERTEXT_MAX) {
    throw new Error(`The ciphertext must be ${CIPHERTEXT_MIN} to ${CIPHERTEXT_MAX} bytes.`);
  }
  return { keys: keys as Uint8Array[], keyUsage, ciphertext };
}

function readAnswer(raw: unknown): string {
  if (raw instanceof Uint8Array) {
    throw new Error('recover(oracle) must return the password as text (str), but it returned bytes. Add .decode("ascii") to turn bytes into text.');
  }
  return readText(raw, 'The password that recover(oracle) returns', PASSWORD_LIMIT);
}

export interface OfflineGuessingOptions {
  /** Fixed choices for tests. Real games always make new random ones. */
  readonly plan?: RealmPlan;
}

/** One fresh game for the browser Challenge. */
export async function createOfflineGuessingChallenge(
  exercise: GuessingExercise,
  options: OfflineGuessingOptions = {},
): Promise<StudentGame<string>> {
  const plan = options.plan ?? randomPlan();
  const kdc = await openRealm(exercise, plan);
  const account = plan.accounts[plan.target]!;
  const password = plan.passwords[plan.target]!;
  const recorded = exercise === 'recorded-login' ? await recordLogin(kdc, account, password) : null;
  const info: WireValue = {
    realm: plan.realm,
    accounts: plan.accounts,
    words: WORDS,
    ...(recorded ? { recorded_login: { account, enc_timestamp: recorded } } : {}),
  };

  return createBudgetedGame<string>({
    budget: REQUEST_LIMIT,
    publicLimit: FREE_CALL_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          const empty = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0);
          if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return info;
        },
      },
      as_req: {
        counted: true,
        run: (argument: unknown): Promise<WireValue> => requestLogin(kdc, readAccount(argument, plan.accounts)),
      },
      string_to_key: {
        counted: false,
        run(argument: unknown): Promise<WireValue> {
          const { passwords, salt } = readStringToKey(argument);
          return Promise.all(passwords.map((candidate) => stringToKeyAes256(candidate, salt)));
        },
      },
      decrypt: {
        counted: false,
        run(argument: unknown): Promise<WireValue> {
          const { keys, keyUsage, ciphertext } = readDecrypt(argument);
          return Promise.all(keys.map((key) => tryKey(key, keyUsage, ciphertext)));
        },
      },
    },
    parseResult: readAnswer,
    async judge(answer, log): Promise<KitJudgement> {
      const replies = log.filter((entry) => entry.method === 'as_req').map((entry) => entry.output as LoginReply);
      // Test the answer on the message this program had. If it never got one, ask the KDC for one.
      const received = replies.findLast((reply) => reply.enc_part !== null) ?? null;
      const ciphertext = recorded ?? (received ?? await requestLogin(kdc, account)).enc_part!;
      const keyUsage = KEY_USAGE[exercise];
      const result: GuessResult = {
        answer,
        won: await passwordDecrypts(answer, { realm: plan.realm, account, keyUsage, ciphertext }),
        requests: replies.length,
        refused: replies.filter((reply) => reply.error !== null).length,
      };
      return {
        won: result.won,
        ...explainGuess(result, exercise, account, password),
        record: {
          exercise,
          realm: plan.realm,
          account,
          password,
          returned_password: answer,
          decrypts_message: result.won,
          tested_message: hex(ciphertext),
          key_usage: keyUsage,
          login_requests: result.requests,
          login_requests_refused: result.refused,
        },
      };
    },
  });
}
