import { readFileSync } from 'node:fs';
import type { StudentGame, WireValue } from 'crypto-lab-hidden-bit/experiments';
import { describe, expect, it } from 'vitest';
import { ctsCbcEncrypt } from '../src/crypto/cts';
import { pbkdf2HmacSha1 } from '../src/crypto/pbkdf2-string2key';
import { dk, nFold, utf8Bytes } from '../src/crypto/simplified-profile';
import {
  ACCOUNT_COUNT,
  BATCH_LIMIT,
  CIPHERTEXT_MAX,
  CIPHERTEXT_MIN,
  FREE_CALL_LIMIT,
  KEY_BYTES,
  KEY_USAGE,
  KEY_USAGE_LIMIT,
  PASSWORD_LIMIT,
  REQUEST_LIMIT,
  SALT_LIMIT,
  WORDS,
  createOfflineGuessingChallenge,
  explainGuess,
  passwordDecrypts,
  randomPlan,
  type GuessingExercise,
  type LoginReply,
  type RealmPlan,
} from '../src/challenge/offline-guessing';
import { fromHex, toHex } from './helpers';

type MessageName = 'enc_part' | 'ticket' | 'enc_timestamp';

/** Made with MIT Kerberos' own library and again with the OpenSSL command line, never with this lab. */
const fixture = JSON.parse(readFileSync(new URL('../python/fixtures/offline-guessing.json', import.meta.url), 'utf8')) as {
  string_to_key: { iterations: number; password: string; salt: string; key: string }[];
  n_fold: { input: string; bits: number; output: string }[];
  aes256_block: { key: string; plaintext: string; ciphertext: string };
  decrypt: { key_usage: number; key: string; ciphertext: string; plaintext: string }[];
  game: RealmPlan & { salt: string; key: string } & Record<MessageName | `${MessageName}_plaintext`, string>;
  verdicts: { case: string; password: string; account: string; message: MessageName; key_usage: number; decrypts: boolean }[];
  /** Rules of the game that the Python kit's test checks as well, so both decide alike. */
  rules: {
    answers: { case: string; answer: WireValue; title: string | null }[];
    calls: { method: string; arguments: WireValue[]; answered: boolean }[];
  };
};
const plan: RealmPlan = fixture.game;
const account = plan.accounts[plan.target]!;
const password = plan.passwords[plan.target]!;

const EXERCISES: readonly GuessingExercise[] = ['as-rep-roasting', 'recorded-login'];
type Info = {
  realm: string;
  accounts: string[];
  words: string[];
  recorded_login?: { account: string; enc_timestamp: Uint8Array };
};

const text = (bytes: Uint8Array | null): string => new TextDecoder().decode(bytes!);
const info = async (game: StudentGame<string>): Promise<Info> => await game.oracles.info([]) as unknown as Info;
const ask = async (game: StudentGame<string>, name: string): Promise<LoginReply> =>
  await game.oracles.as_req(name) as unknown as LoginReply;

/** Make a key for every word and return the word whose key decrypts the message. */
async function testWords(game: StudentGame<string>, given: Info, name: string, usage: number, ciphertext: Uint8Array): Promise<string> {
  const keys = await game.oracles.string_to_key([given.words, given.realm + name]);
  const opened = await game.oracles.decrypt([keys, usage, ciphertext] as WireValue) as (Uint8Array | null)[];
  return given.words.find((_, index) => opened[index] !== null) ?? 'not found';
}

/** The worked program of the first exercise. With 'ticket' it is the control. */
async function roast(game: StudentGame<string>, part: 'enc_part' | 'ticket' = 'enc_part'): Promise<string> {
  const given = await info(game);
  for (const name of given.accounts) {
    const reply = await ask(game, name);
    if (reply.error === null) return testWords(game, given, name, 3, reply[part]!);
  }
  return 'not found';
}

/** The worked program of the second exercise. */
async function crackRecording(game: StudentGame<string>): Promise<string> {
  const given = await info(game);
  const login = given.recorded_login!;
  return testWords(game, given, login.account, 1, login.enc_timestamp);
}

// Some tests make hundreds of slow keys: about 5 seconds on a busy computer, the default limit.
describe('Offline password guessing Challenge', { timeout: 60_000 }, () => {
  it('pins the limits, the key usage numbers and the values each exercise discloses', async () => {
    expect({
      ACCOUNT_COUNT, REQUEST_LIMIT, FREE_CALL_LIMIT, BATCH_LIMIT, PASSWORD_LIMIT, SALT_LIMIT,
      KEY_BYTES, KEY_USAGE_LIMIT, CIPHERTEXT_MIN, CIPHERTEXT_MAX,
    }).toEqual({
      ACCOUNT_COUNT: 4, REQUEST_LIMIT: 8, FREE_CALL_LIMIT: 256, BATCH_LIMIT: 100, PASSWORD_LIMIT: 64, SALT_LIMIT: 128,
      KEY_BYTES: 32, KEY_USAGE_LIMIT: 1023, CIPHERTEXT_MIN: 28, CIPHERTEXT_MAX: 512,
    });
    expect(KEY_USAGE).toEqual({ 'as-rep-roasting': 3, 'recorded-login': 1 });
    expect(new Set(WORDS).size).toBe(100);
    for (const word of WORDS) expect(word).toMatch(/^[A-Za-z0-9!]{6,11}$/);

    const asked = await info(await createOfflineGuessingChallenge('as-rep-roasting', { plan }));
    expect(asked).toEqual({ realm: plan.realm, accounts: plan.accounts, words: WORDS });
    const recorded = await info(await createOfflineGuessingChallenge('recorded-login', { plan }));
    expect(recorded).toEqual({
      realm: plan.realm, accounts: plan.accounts, words: WORDS,
      recorded_login: { account, enc_timestamp: expect.any(Uint8Array) },
    });
  });

  it('reproduces the values from MIT Kerberos, OpenSSL and the RFCs', async () => {
    for (const row of fixture.string_to_key) {
      const longTerm = await dk(await pbkdf2HmacSha1(row.password, row.salt, row.iterations), utf8Bytes('kerberos'));
      expect(toHex(longTerm)).toBe(row.key);
    }
    for (const row of fixture.n_fold) expect(toHex(nFold(utf8Bytes(row.input), row.bits / 8))).toBe(row.output);
    const block = fixture.aes256_block;
    expect(toHex(await ctsCbcEncrypt(fromHex(block.key), fromHex(block.plaintext)))).toBe(block.ciphertext);

    // The two free helpers give the outside values.
    const game = await createOfflineGuessingChallenge('as-rep-roasting', { plan });
    const [key] = await game.oracles.string_to_key([[password], fixture.game.salt]) as Uint8Array[];
    expect(toHex(key!)).toBe(fixture.game.key);
    const messages = [
      ...fixture.decrypt,
      { key_usage: 3, key: fixture.game.key, ciphertext: fixture.game.enc_part, plaintext: fixture.game.enc_part_plaintext },
      { key_usage: 1, key: fixture.game.key, ciphertext: fixture.game.enc_timestamp, plaintext: fixture.game.enc_timestamp_plaintext },
    ];
    for (const row of messages) {
      const [opened, wrong] = await game.oracles.decrypt(
        [[fromHex(row.key), new Uint8Array(32)], row.key_usage, fromHex(row.ciphertext)],
      ) as (Uint8Array | null)[];
      expect(text(opened!)).toBe(row.plaintext);
      expect(wrong).toBeNull();
    }

    // The win condition gives the outside verdicts.
    for (const row of fixture.verdicts) {
      const ciphertext = fromHex(fixture.game[row.message]);
      const message = { realm: plan.realm, account: row.account, keyUsage: row.key_usage, ciphertext };
      expect(await passwordDecrypts(row.password, message), row.case).toBe(row.decrypts);
    }
  });

  it('is won by testing the words on the right message in fresh games, and by nothing else', async () => {
    for (let trial = 0; trial < 2; trial += 1) {
      for (const [exercise, attack] of [['as-rep-roasting', roast], ['recorded-login', crackRecording]] as const) {
        const game = await createOfflineGuessingChallenge(exercise);
        const outcome = await game.finish(game.parseResult(await attack(game)));
        expect(outcome).toMatchObject({ won: true, title: 'Password recovered' });
      }
      // Control 1: the ticket is encrypted with the KDC's random key, so no word opens it.
      const ticket = await createOfflineGuessingChallenge('as-rep-roasting');
      const lost = await ticket.finish(ticket.parseResult(await roast(ticket, 'ticket')));
      expect(lost).toMatchObject({ won: false, title: 'This text is not on the word list' });
      // Control 2: the winning program of the first exercise gets nothing from a KDC that requires pre-authentication.
      const strict = await createOfflineGuessingChallenge('recorded-login');
      const refused = await strict.finish(strict.parseResult(await roast(strict)));
      expect(refused).toMatchObject({ won: false, title: 'This text is not on the word list' });
      expect(refused.detail).toContain('Login requests in this game: 4. Refused by the KDC: 4.');
    }
  });

  it('draws a new realm, accounts, passwords, target and messages for every game', async () => {
    const plans = Array.from({ length: 600 }, randomPlan);
    expect(new Set(plans.map((each) => each.realm)).size).toBeGreaterThan(590);
    expect(new Set(plans.flatMap((each) => each.accounts)).size).toBeGreaterThan(2_350);
    expect(new Set(plans.map((each) => each.target))).toEqual(new Set([0, 1, 2, 3]));
    // 2,400 draws miss one particular word with probability 0.99^2400, about 3 in 10^11.
    const drawn = plans.flatMap((each) => each.passwords);
    expect(new Set(drawn)).toEqual(new Set(WORDS));
    // Every word is equally likely: the first 56 words are 56% of the draws, within 5 standard deviations.
    // (One byte modulo 100 would favour exactly those 56 words.)
    const early = drawn.filter((word) => WORDS.indexOf(word) < 56).length;
    expect(Math.abs(early - 0.56 * 2_400)).toBeLessThan(5 * Math.sqrt(2_400 * 0.56 * 0.44));
    // Every account gets a password of its own. All four differ in 94% of the plans: about 565 of 600, give or take 6.
    expect(plans.filter((each) => new Set(each.passwords).size === ACCOUNT_COUNT).length).toBeGreaterThan(500);
    for (const each of plans) {
      expect(each.realm).toMatch(/^LAB-[0-9A-F]{6}\.EXAMPLE$/);
      expect(new Set(each.accounts).size).toBe(ACCOUNT_COUNT);
      for (const name of each.accounts) expect(name).toMatch(/^user-[0-9a-f]{6}$/);
      expect(each.passwords).toHaveLength(ACCOUNT_COUNT);
    }

    const [first, second] = [
      await createOfflineGuessingChallenge('recorded-login'), await createOfflineGuessingChallenge('recorded-login'),
    ];
    const [one, two] = [await info(first), await info(second)];
    expect(one.realm).not.toBe(two.realm);
    expect(one.accounts).not.toEqual(two.accounts);
    expect(one.recorded_login!.enc_timestamp).not.toEqual(two.recorded_login!.enc_timestamp);
    // Two replies in one game are different messages as well.
    const game = await createOfflineGuessingChallenge('as-rep-roasting', { plan });
    const replies = [await ask(game, account), await ask(game, account)];
    expect(replies[0]!.enc_part).not.toEqual(replies[1]!.enc_part);
    expect(replies[0]!.ticket).not.toEqual(replies[1]!.ticket);
    const contents = await Promise.all(replies.map(async (reply) => {
      const [opened] = await game.oracles.decrypt([[fromHex(fixture.game.key)], 3, reply.enc_part!]) as Uint8Array[];
      return JSON.parse(text(opened!)) as { nonce: string; ksession_tgs_hex: string };
    }));
    expect(contents[0]!.nonce).not.toBe(contents[1]!.nonce);
    expect(contents[0]!.ksession_tgs_hex).not.toBe(contents[1]!.ksession_tgs_hex);
  });

  it('answers without pre-authentication for one account in the first exercise and for none in the second', async () => {
    for (let target = 0; target < ACCOUNT_COUNT; target += 1) {
      for (const exercise of EXERCISES) {
        const game = await createOfflineGuessingChallenge(exercise, { plan: { ...plan, target } });
        for (const [index, name] of plan.accounts.entries()) {
          const reply = await ask(game, name);
          if (exercise === 'as-rep-roasting' && index === target) {
            expect(reply).toEqual({ error: null, enc_part: expect.any(Uint8Array), ticket: expect.any(Uint8Array) });
            // The reply is a real one: the password's key opens enc_part, and its plaintext names this realm.
            const [key] = await game.oracles.string_to_key([[plan.passwords[index]!], plan.realm + name]) as Uint8Array[];
            const [opened] = await game.oracles.decrypt([[key!], 3, reply.enc_part!]) as Uint8Array[];
            const content = JSON.parse(text(opened!)) as { endtime: number };
            expect(content).toMatchObject({ realm: plan.realm, sname: `krbtgt/${plan.realm}` });
            expect(Math.abs(content.endtime - Date.now() - 8 * 60 * 60 * 1000)).toBeLessThan(60_000);
          } else {
            expect(reply).toEqual({
              error: `KDC_ERR_PREAUTH_REQUIRED: ${name} requires PA-ENC-TIMESTAMP in the AS-REQ`, enc_part: null, ticket: null,
            });
          }
        }
        if (exercise === 'recorded-login') {
          const login = (await info(game)).recorded_login!;
          expect(login.account).toBe(plan.accounts[target]);
          const [key] = await game.oracles.string_to_key([[plan.passwords[target]!], plan.realm + login.account]) as Uint8Array[];
          const [opened] = await game.oracles.decrypt([[key!], 1, login.enc_timestamp]) as Uint8Array[];
          expect(Math.abs(JSON.parse(text(opened!)).patimestamp - Date.now())).toBeLessThan(60_000);
        }
      }
    }
  });

  it('needs the password whose key decrypts this message: one bit, realm, account or letter decides', async () => {
    const message = { realm: plan.realm, account, keyUsage: 3, ciphertext: fromHex(fixture.game.enc_part) };
    const recorded = { realm: plan.realm, account, keyUsage: 1, ciphertext: fromHex(fixture.game.enc_timestamp) };
    const changed = fromHex(fixture.game.enc_part);
    changed[20]! ^= 1;
    expect(await passwordDecrypts(password, message)).toBe(true);
    expect(await passwordDecrypts(password, recorded)).toBe(true);
    expect(await passwordDecrypts(password, { ...message, ciphertext: changed })).toBe(false);
    expect(await passwordDecrypts(password, { ...message, realm: 'LAB-1A2B3D.EXAMPLE' })).toBe(false);
    expect(await passwordDecrypts(password, { ...message, account: plan.accounts[0]! })).toBe(false);
    expect(await passwordDecrypts(password, { ...message, keyUsage: 1 })).toBe(false);
    expect(await passwordDecrypts('RIVER22', message)).toBe(false);
    // Of all 100 words, exactly one opens each message.
    for (const each of [message, recorded]) {
      const opening = await Promise.all(WORDS.map((word) => passwordDecrypts(word, each)));
      expect(WORDS.filter((_, index) => opening[index])).toEqual([password]);
    }

    // Whole games: the target's password wins. The password of another account does not.
    for (const exercise of EXERCISES) {
      for (const [index, candidate] of plan.passwords.entries()) {
        const game = await createOfflineGuessingChallenge(exercise, { plan });
        expect((await game.finish(game.parseResult(candidate))).won).toBe(index === plan.target);
      }
    }
  });

  it('says in plain words what happened', () => {
    const say = (exercise: GuessingExercise, answer: string, won: boolean, requests: number, refused: number): string => {
      const { title, detail } = explainGuess({ answer, won, requests, refused }, exercise, account, password);
      return `${title}: ${detail}`;
    };
    expect(say('as-rep-roasting', 'river22', true, 3, 2)).toBe(
      `Password recovered: The key made from “river22” decrypts the login reply of ${account}. Login requests in this game: 3. Refused by the KDC: 2.`);
    expect(say('recorded-login', 'river22', true, 0, 0)).toBe(
      `Password recovered: The key made from “river22” decrypts the recorded login request of ${account}.`);
    expect(say('as-rep-roasting', 'not found', false, 1, 0)).toBe(
      `This text is not on the word list: You returned “not found”. Every password in this game is on the list. The password of ${account} was “river22”. Login requests in this game: 1. Refused by the KDC: 0.`);
    expect(say('recorded-login', 'tiger7', false, 0, 0)).toBe(
      `Wrong password: The key made from “tiger7” does not decrypt the recorded login request of ${account}. The password was “river22”.`);
  });

  it('stops the game on wrong arguments and wrong return types', async () => {
    const key = new Uint8Array(KEY_BYTES);
    const ciphertext = fromHex(fixture.game.enc_part);
    const salt = fixture.game.salt;
    const many = (count: number, value: WireValue): WireValue[] => Array.from({ length: count }, () => value);
    const wrong: [string, WireValue, RegExp][] = [
      ['info', 'realm', /oracle\.info\(\) with nothing between the parentheses/],
      ['as_req', [], /needs one account name as text/],
      ['as_req', [account, 'river22'], /needs one account name as text/],
      ['as_req', 'nobody', /no account named “nobody”/],
      ['string_to_key', ['river22', salt], /needs a list of passwords and then the salt/],
      ['string_to_key', ['river22'], /needs a list of passwords and then the salt/],
      ['string_to_key', [['river22'], salt, 3], /needs a list of passwords and then the salt/],
      ['string_to_key', [[], salt], /takes 1 to 100 passwords in one call, and you sent 0/],
      ['string_to_key', [many(BATCH_LIMIT + 1, 'river22'), salt], /takes 1 to 100 passwords in one call, and you sent 101/],
      ['string_to_key', [['river22', 7], salt], /Each password must be text with 1 to 64 characters/],
      ['string_to_key', [[''], salt], /Each password must be text with 1 to 64 characters/],
      ['string_to_key', [['x'.repeat(PASSWORD_LIMIT + 1)], salt], /Each password must be text with 1 to 64 characters/],
      ['string_to_key', [['river22'], ''], /The salt must be text with 1 to 128 characters/],
      ['string_to_key', [['river22'], 'x'.repeat(SALT_LIMIT + 1)], /The salt must be text with 1 to 128 characters/],
      ['decrypt', [key, 3, ciphertext], /needs a list of keys, the key usage and the ciphertext/],
      ['decrypt', [[key], ciphertext], /needs a list of keys, the key usage and the ciphertext/],
      ['decrypt', [[key], 3, ciphertext, 1], /needs a list of keys, the key usage and the ciphertext/],
      ['decrypt', [[], 3, ciphertext], /takes 1 to 100 keys in one call, and you sent 0/],
      ['decrypt', [many(BATCH_LIMIT + 1, key), 3, ciphertext], /takes 1 to 100 keys in one call, and you sent 101/],
      ['decrypt', [[key.slice(1)], 3, ciphertext], /Each key must be 32 bytes/],
      ['decrypt', [['x'.repeat(KEY_BYTES)], 3, ciphertext], /Each key must be 32 bytes/],
      ['decrypt', [[key], 0, ciphertext], /key usage must be a whole number from 1 to 1023/],
      ['decrypt', [[key], 1.5, ciphertext], /key usage must be a whole number from 1 to 1023/],
      ['decrypt', [[key], KEY_USAGE_LIMIT + 1, ciphertext], /key usage must be a whole number from 1 to 1023/],
      ['decrypt', [[key], 3, null], /The ciphertext is None.*look at "error" in the reply first/],
      ['decrypt', [[key], 3, 'x'.repeat(CIPHERTEXT_MIN)], /ciphertext must be 28 to 512 bytes/],
      ['decrypt', [[key], 3, new Uint8Array(CIPHERTEXT_MIN - 1)], /ciphertext must be 28 to 512 bytes/],
      ['decrypt', [[key], 3, new Uint8Array(CIPHERTEXT_MAX + 1)], /ciphertext must be 28 to 512 bytes/],
    ];
    for (const [method, argument, message] of wrong) {
      const game = await createOfflineGuessingChallenge('as-rep-roasting', { plan });
      await expect(game.oracles[method]!(argument), `${method} ${message}`).rejects.toThrow(message);
      await expect(game.oracles.info([])).rejects.toThrow(/This game has ended/);
    }

    const game = await createOfflineGuessingChallenge('as-rep-roasting', { plan });
    expect(await game.oracles.decrypt([many(BATCH_LIMIT, key), KEY_USAGE_LIMIT, new Uint8Array(CIPHERTEXT_MAX)]))
      .toEqual(many(BATCH_LIMIT, null));
    expect(await game.oracles.decrypt([[key], 1, new Uint8Array(CIPHERTEXT_MIN)])).toEqual([null]);
    expect(await game.oracles.string_to_key([['x'.repeat(PASSWORD_LIMIT)], 'x'.repeat(SALT_LIMIT)])).toHaveLength(1);
    expect(game.parseResult('river22')).toBe('river22');
    expect(game.parseResult('x'.repeat(PASSWORD_LIMIT))).toHaveLength(PASSWORD_LIMIT);
    expect(() => game.parseResult(utf8Bytes('river22'))).toThrow(/returned bytes.*decode\("ascii"\)/);
    for (const answer of ['', 'x'.repeat(PASSWORD_LIMIT + 1), 7, null, ['river22'], { password: 'river22' }]) {
      expect(() => game.parseResult(answer)).toThrow(/password that recover\(oracle\) returns must be text with 1 to 64 characters/);
    }
  });

  it('stops the game after 8 login requests or 256 free calls', async () => {
    const asking = await createOfflineGuessingChallenge('as-rep-roasting', { plan });
    for (let call = 0; call < REQUEST_LIMIT; call += 1) await ask(asking, plan.accounts[call % ACCOUNT_COUNT]!);
    await expect(ask(asking, account)).rejects.toThrow(/allows 8 oracle calls, and your program made call number 9 \(oracle\.as_req\)/);

    const reading = await createOfflineGuessingChallenge('as-rep-roasting', { plan });
    await ask(reading, account);
    await reading.oracles.string_to_key([['river22'], fixture.game.salt]);
    await reading.oracles.decrypt([[new Uint8Array(KEY_BYTES)], 3, fromHex(fixture.game.enc_part)]);
    for (let call = 2; call < FREE_CALL_LIMIT; call += 1) await info(reading);
    await expect(info(reading)).rejects.toThrow(/at most 256 calls/);
  });

  it('judges the message the program received and records it with the result', async () => {
    const game = await createOfflineGuessingChallenge('as-rep-roasting', { plan });
    await ask(game, account);
    const reply = await ask(game, account); // The latest reply is the one that counts.
    const other = await ask(game, plan.accounts[0]!);
    expect(other.enc_part).toBeNull();
    const outcome = await game.finish(game.parseResult(password));
    expect(outcome.record).toEqual({
      exercise: 'as-rep-roasting', realm: plan.realm, account, password, returned_password: password,
      decrypts_message: true, tested_message: toHex(reply.enc_part!), key_usage: 3,
      login_requests: 3, login_requests_refused: 1,
    });

    // Without a request, the lab asks its KDC for a reply to test the answer on.
    const lazy = await createOfflineGuessingChallenge('as-rep-roasting', { plan });
    const guessed = (await lazy.finish(lazy.parseResult('tiger7'))).record as Record<string, unknown>;
    expect(guessed).toMatchObject({ decrypts_message: false, returned_password: 'tiger7', login_requests: 0, login_requests_refused: 0 });
    expect(await passwordDecrypts(password, {
      realm: plan.realm, account, keyUsage: 3, ciphertext: fromHex(guessed.tested_message as string),
    })).toBe(true);

    const login = await createOfflineGuessingChallenge('recorded-login', { plan });
    const { recorded_login: recorded } = await info(login);
    expect((await login.finish(login.parseResult(password))).record).toMatchObject({
      exercise: 'recorded-login', decrypts_message: true, tested_message: toHex(recorded!.enc_timestamp), key_usage: 1,
    });
  });

  it('decides unusual calls and answers by the same table as the Python kit', async () => {
    for (const row of fixture.rules.answers) {
      const game = await createOfflineGuessingChallenge('as-rep-roasting', { plan });
      if (row.title === null) expect(() => game.parseResult(row.answer), row.case).toThrow('must be text with 1 to 64 characters');
      else expect((await game.finish(game.parseResult(row.answer))).title, row.case).toBe(row.title);
    }
    for (const row of fixture.rules.calls) {
      const game = await createOfflineGuessingChallenge('as-rep-roasting', { plan });
      // From Python, one argument arrives as itself, and several arrive as a list.
      const call = game.oracles[row.method]!(row.arguments.length === 1 ? row.arguments[0] : row.arguments);
      const answered = await call.then(() => true, () => false);
      expect(answered, `${row.method} ${JSON.stringify(row.arguments)}`).toBe(row.answered);
    }
  });
});
