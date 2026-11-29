import { beforeEach, describe, expect, it } from 'vitest';
import { buildNsKeys, runNeedhamSchroeder } from '../src/protocols/needham-schroeder';
import { runLoweAttackAgainstFix, runNeedhamSchroederWithLoweFix } from '../src/protocols/lowe-fix';
import { runLoweAttack } from '../src/attacks/lowe-attack';
import {
  KDC_ERR_PREAUTH_FAILED,
  KDC_ERR_PREAUTH_REQUIRED,
  KRB_AP_ERR_SKEW,
  KeyDistributionCenter,
  type PaEncTimestamp,
  type TgsAuthenticator,
  type TgsRequestBody,
} from '../src/principals/kdc';
import { ServicePrincipal } from '../src/principals/service';
import { apExchange, asExchange, replayApReq, runKerberosV5, tgsExchange, verifyApRep } from '../src/protocols/kerberos-v5';
import { decryptAes256CtsHmacSha196, encryptAes256CtsHmacSha196, keyedChecksumSha196 } from '../src/crypto/etype-aes256';
import { stringToKeyAes256 } from '../src/crypto/pbkdf2-string2key';
import { toHex } from './helpers';

const MIN = 60 * 1000;
const encoder = new TextEncoder();

function jsonBytes(value: unknown): Uint8Array {
  return encoder.encode(JSON.stringify(value));
}

function freshService(kdc: KeyDistributionCenter): ServicePrincipal {
  const key = kdc.registerService('http/web.lab.example');
  return new ServicePrincipal('http/web.lab.example', 'LAB.EXAMPLE', toHex(key));
}

async function freshKdc(): Promise<KeyDistributionCenter> {
  const kdc = new KeyDistributionCenter('LAB.EXAMPLE');
  await kdc.registerUser('alice', 'correct-horse-battery-staple');
  return kdc;
}

async function tgsFixture(kdc: KeyDistributionCenter, now: number, clientNow = now): Promise<{
  asRep: Awaited<ReturnType<typeof asExchange>>['asRep'];
  clientTgsKey: Uint8Array;
  request: TgsRequestBody;
  authenticatorCipher: Uint8Array;
}> {
  const as = await asExchange(kdc, 'alice', 'correct-horse-battery-staple', now);
  const request: TgsRequestBody = {
    realm: kdc.realm,
    sname: 'http/web.lab.example',
    nonce: '11'.repeat(16),
    till: now + 4 * 60 * MIN,
  };
  const checksum = await keyedChecksumSha196(as.clientTgsKey, 6, jsonBytes(request));
  const auth: TgsAuthenticator = {
    crealm: kdc.realm,
    cname: 'alice',
    ctime: clientNow,
    cusec: 123456,
    cksum: toHex(checksum),
  };
  const cipher = await encryptAes256CtsHmacSha196(as.clientTgsKey, 7, jsonBytes(auth));
  return { asRep: as.asRep, clientTgsKey: as.clientTgsKey, request, authenticatorCipher: cipher.raw };
}

describe('Needham-Schroeder public-key', () => {
  it('authenticates on a clean run (no attacker)', async () => {
    const ns = await runNeedhamSchroeder(await buildNsKeys());
    expect(ns.accepted).toBe(true);
    expect(ns.messages).toHaveLength(3);
  });

  it('makes Alice abort when message 2 does not echo her Na', async () => {
    const ns = await runNeedhamSchroeder(await buildNsKeys(), (reply) => ({ ...reply, Na: '00'.repeat(16) }));
    expect(ns.accepted).toBe(false);
    expect(ns.rejectedReason).toMatch(/nonce mismatch/i);
    expect(ns.messages).toHaveLength(2);
  });
});

describe('Lowe man-in-the-middle attack (1995)', () => {
  it('makes Bob accept a run he believes is from Alice, who never contacted him', async () => {
    const lowe = await runLoweAttack(await buildNsKeys());
    expect(lowe.bobAccepted).toBe(true);
    expect(lowe.aliceBelievesPeer).toBe('Mallory');
    expect(lowe.bobBelievesPeer).toBe('Alice');
    expect(lowe.messages).toHaveLength(6);
  });
});

describe('Lowe fix (identity binding in message 2)', () => {
  it('accepts an honest direct run and binds Bob’s identity into message 2', async () => {
    const fixed = await runNeedhamSchroederWithLoweFix(await buildNsKeys());
    expect(fixed.accepted).toBe(true);
    expect(fixed.rejectedReason).toBeNull();
    const m2 = fixed.messages.find((m) => m.step === 2);
    expect(m2?.decoded.B).toBe('Bob'); // the one-line patch
  });

  it('retains the original Na check as well as adding Bob identity', async () => {
    const fixed = await runNeedhamSchroederWithLoweFix(
      await buildNsKeys(),
      (reply) => ({ ...reply, Na: 'ff'.repeat(16) }),
    );
    expect(fixed.accepted).toBe(false);
    expect(fixed.rejectedReason).toMatch(/nonce mismatch/i);
    expect(fixed.messages).toHaveLength(2);
  });

  it('blocks the Lowe relay that the unpatched protocol accepts (both directions)', async () => {
    const keys = await buildNsKeys();

    // Same attacker, same relay, same keys — only the protocol differs.
    const unpatched = await runLoweAttack(keys);
    const patched = await runLoweAttackAgainstFix(keys);

    // Direction 1: without the fix the attack works.
    expect(unpatched.bobAccepted, 'unpatched NS must still be vulnerable').toBe(true);

    // Direction 2: with the fix Alice aborts and Bob is never fooled.
    expect(patched.aliceAborted, 'Lowe fix must abort the relayed run').toBe(true);
    expect(patched.bobAccepted, 'Bob must not authenticate the forged run').toBe(false);
    expect(patched.rejectedReason).toMatch(/identity mismatch/i);
  });

  it('runs Mallory’s real relay against the fix, and dies at the identity check', async () => {
    const run = await runLoweAttackAgainstFix(await buildNsKeys());

    // Mallory is genuinely on the wire: Alice talks to her, she re-seals for Bob.
    expect(run.aliceIntendedPeer).toBe('Mallory');
    expect(run.messages.some((m) => m.from === 'Mallory' && m.to === 'Bob')).toBe(true);

    // Bob's reply names him — that name is what Alice checks.
    const m3 = run.messages.find((m) => m.step === 3);
    expect(m3?.decoded.B).toBe('Bob');

    // The run stops at step 4: Nb is never returned, so there is no step 5 or 6.
    expect(run.messages.map((m) => m.step)).toEqual([1, 2, 3, 4]);
    expect(run.messages.some((m) => m.label.includes('{Nb}'))).toBe(false);
  });
});

describe('Kerberos v5 AS / TGS / AP', () => {
  let kdc: KeyDistributionCenter;
  let service: ServicePrincipal;
  let now: number;

  beforeEach(async () => {
    kdc = await freshKdc();
    service = freshService(kdc);
    now = 1_700_000_000_000; // fixed, deterministic wall clock for the test
  });

  it('completes the full exchange and mutually authenticates', async () => {
    const run = await runKerberosV5(kdc, service, 'alice', 'correct-horse-battery-staple', now);
    expect(run.apAccepted).toBe(true);
    expect(run.mutuallyAuthenticated).toBe(true);
    expect(run.apReason).toBeUndefined();
    // AS-REQ/REP, TGS-REQ/REP, AP-REQ/REP
    expect(run.records.map((r) => r.label)).toEqual(['AS-REQ', 'AS-REP', 'TGS-REQ', 'TGS-REP', 'AP-REQ', 'AP-REP']);
    expect(run.apRep).toBeDefined();
  });

  it('uses unpredictable, non-reused AS nonces even at the same millisecond', async () => {
    const first = await asExchange(kdc, 'alice', 'correct-horse-battery-staple', now);
    const second = await asExchange(kdc, 'alice', 'correct-horse-battery-staple', now);
    const n1 = String(first.records[0].decoded.nonce);
    const n2 = String(second.records[0].decoded.nonce);
    expect(n1).toMatch(/^[0-9a-f]{32}$/);
    expect(n2).toMatch(/^[0-9a-f]{32}$/);
    expect(n2).not.toBe(n1);
  });

  it('binds a TGS request checksum to its requested service', async () => {
    const fixture = await tgsFixture(kdc, now);
    const changed = { ...fixture.request, sname: 'http/other.lab.example' };
    await expect(
      kdc.issueTgsRep(fixture.asRep.tgt, fixture.authenticatorCipher, changed, now, 4 * 60 * MIN),
    ).rejects.toThrow(/checksum mismatch/i);
  });

  it('returns the same TGS reply for an identical recent request and rejects a changed replay', async () => {
    const fixture = await tgsFixture(kdc, now);
    const first = await kdc.issueTgsRep(
      fixture.asRep.tgt,
      fixture.authenticatorCipher,
      fixture.request,
      now,
      4 * 60 * MIN,
    );
    const repeat = await kdc.issueTgsRep(
      fixture.asRep.tgt,
      fixture.authenticatorCipher,
      fixture.request,
      now + 500,
      4 * 60 * MIN,
    );
    expect(repeat.encPartForClient).toEqual(first.encPartForClient);
    expect(repeat.serviceTicket.cipher).toEqual(first.serviceTicket.cipher);

    await expect(
      kdc.issueTgsRep(
        fixture.asRep.tgt,
        fixture.authenticatorCipher,
        { ...fixture.request, nonce: '22'.repeat(16) },
        now + 500,
        4 * 60 * MIN,
      ),
    ).rejects.toThrow(/KRB_AP_ERR_REPEAT/i);
  });

  it('checks TGS authenticator freshness at both skew boundaries', async () => {
    for (const off of [-5, 5]) {
      const k = await freshKdc();
      freshService(k);
      const fixture = await tgsFixture(k, now, now + off * MIN);
      await expect(
        k.issueTgsRep(fixture.asRep.tgt, fixture.authenticatorCipher, fixture.request, now, 4 * 60 * MIN),
      ).resolves.toBeDefined();
    }
    for (const off of [-6, 6]) {
      const k = await freshKdc();
      freshService(k);
      const fixture = await tgsFixture(k, now, now + off * MIN);
      await expect(
        k.issueTgsRep(fixture.asRep.tgt, fixture.authenticatorCipher, fixture.request, now, 4 * 60 * MIN),
      ).rejects.toThrow(/skew/i);
    }
  });

  it('caps a service ticket at its near-expiry TGT', async () => {
    const near = new KeyDistributionCenter('LAB.EXAMPLE');
    await near.registerUser('legacy', 'pw', { requirePreauth: false });
    near.registerService('http/web.lab.example');
    const asRep = await near.issueAsRep('legacy', 'as-nonce', now, MIN);
    const clientKey = await near.buildClientKey('legacy');
    const clear = await decryptAes256CtsHmacSha196(clientKey, 3, asRep.encPartForClient);
    const part = JSON.parse(new TextDecoder().decode(clear)) as { ksession_tgs_hex: string };
    const session = Uint8Array.from((part.ksession_tgs_hex.match(/../g) ?? []).map((h) => Number.parseInt(h, 16)));
    const tgs = await tgsExchange(near, asRep, 'legacy', session, 'http/web.lab.example', now, now);
    expect(tgs.tgsRep.endtime).toBe(now + MIN);
  });

  it('rejects substituted AS-REP receipt fields even when the nonce is intact', async () => {
    for (const [field, value, error] of [
      ['realm', 'EVIL.EXAMPLE', /realm mismatch/i],
      ['sname', 'krbtgt/EVIL.EXAMPLE', /server identity mismatch/i],
      ['endtime', now + 1, /endtime mismatch/i],
    ] as const) {
      const k = await freshKdc();
      const original = k.issueAsRep.bind(k);
      k.issueAsRep = async (...args: Parameters<KeyDistributionCenter['issueAsRep']>) => {
        const reply = await original(...args);
        const key = await k.buildClientKey('alice');
        const clear = await decryptAes256CtsHmacSha196(key, 3, reply.encPartForClient);
        const body = JSON.parse(new TextDecoder().decode(clear)) as Record<string, unknown>;
        body[field] = value;
        const changed = await encryptAes256CtsHmacSha196(key, 3, jsonBytes(body));
        return { ...reply, encPartForClient: changed.raw };
      };
      await expect(asExchange(k, 'alice', 'correct-horse-battery-staple', now)).rejects.toThrow(error);
    }
  });

  it('rejects substituted TGS-REP receipt fields', async () => {
    for (const [field, value, error] of [
      ['nonce', '00'.repeat(16), /nonce mismatch/i],
      ['realm', 'EVIL.EXAMPLE', /realm mismatch/i],
      ['sname', 'http/other.lab.example', /server identity mismatch/i],
      ['endtime', now + 1, /ticket fields mismatch/i],
    ] as const) {
      const k = await freshKdc();
      const s = freshService(k);
      const as = await asExchange(k, 'alice', 'correct-horse-battery-staple', now);
      const original = k.issueTgsRep.bind(k);
      k.issueTgsRep = async (...args: Parameters<KeyDistributionCenter['issueTgsRep']>) => {
        const reply = await original(...args);
        const clear = await decryptAes256CtsHmacSha196(as.clientTgsKey, 8, reply.encPartForClient);
        const body = JSON.parse(new TextDecoder().decode(clear)) as Record<string, unknown>;
        body[field] = value;
        const changed = await encryptAes256CtsHmacSha196(as.clientTgsKey, 8, jsonBytes(body));
        return { ...reply, encPartForClient: changed.raw };
      };
      await expect(
        tgsExchange(k, as.asRep, 'alice', as.clientTgsKey, s.name, now, now),
      ).rejects.toThrow(error);
    }
  });

  it('rejects AP authenticators whose client identity or realm does not match the ticket', async () => {
    const run = await runKerberosV5(kdc, service, 'alice', 'correct-horse-battery-staple', now);
    for (const identity of [
      { crealm: service.realm, cname: 'bob' },
      { crealm: 'OTHER.EXAMPLE', cname: 'alice' },
    ]) {
      const auth = await encryptAes256CtsHmacSha196(
        run.clientSvcKey,
        11,
        jsonBytes({ ...identity, ctime: now, cusec: 333, cksum: 'ap-req' }),
      );
      const checked = await apExchange(
        new ServicePrincipal(service.name, service.realm, service.keyHex),
        run.serviceTicket,
        identity.cname,
        run.clientSvcKey,
        now,
        now,
        undefined,
        auth.raw,
      );
      expect(checked.accepted).toBe(false);
      expect(checked.reason).toMatch(/identity mismatch/i);
    }
  });

  it('rejects a ticket named for a different service even when both services share a key', async () => {
    const run = await runKerberosV5(kdc, service, 'alice', 'correct-horse-battery-staple', now);
    const other = new ServicePrincipal('http/other.lab.example', service.realm, service.keyHex);
    const checked = await apExchange(other, run.serviceTicket, 'alice', run.clientSvcKey, now, now);
    expect(checked.accepted).toBe(false);
    expect(checked.reason).toMatch(/not for this service/i);
  });

  it('applies the same skew allowance at both ticket lifetime boundaries', async () => {
    const run = await runKerberosV5(kdc, service, 'alice', 'correct-horse-battery-staple', now);
    const serviceKey = Uint8Array.from((service.keyHex.match(/../g) ?? []).map((h) => Number.parseInt(h, 16)));
    const clear = await decryptAes256CtsHmacSha196(serviceKey, 2, run.serviceTicket.cipher);
    const original = JSON.parse(new TextDecoder().decode(clear)) as {
      starttime: number;
      endtime: number;
      [key: string]: unknown;
    };
    const check = async (starttime: number, endtime: number) => {
      const sealed = await encryptAes256CtsHmacSha196(serviceKey, 2, jsonBytes({ ...original, starttime, endtime }));
      return apExchange(
        new ServicePrincipal(service.name, service.realm, service.keyHex),
        { ...run.serviceTicket, cipher: sealed.raw },
        'alice',
        run.clientSvcKey,
        now,
        now,
      );
    };

    await expect(check(now + 5 * MIN, now + 60 * MIN)).resolves.toMatchObject({ accepted: true });
    await expect(check(now + 5 * MIN + 1, now + 60 * MIN)).resolves.toMatchObject({ accepted: false, reason: 'ticket not yet valid' });
    await expect(check(now - 60 * MIN, now - 5 * MIN)).resolves.toMatchObject({ accepted: true });
    await expect(check(now - 60 * MIN, now - 5 * MIN - 1)).resolves.toMatchObject({ accepted: false, reason: 'ticket expired' });
  });

  it('requires the client to decrypt AP-REP and verify both echoed time fields', async () => {
    const run = await runKerberosV5(kdc, service, 'alice', 'correct-horse-battery-staple', now);
    await expect(verifyApRep(run.clientSvcKey, run.apRep as Uint8Array, run.lastAuth)).resolves.toBeUndefined();

    const wrongEcho = await encryptAes256CtsHmacSha196(
      run.clientSvcKey,
      12,
      jsonBytes({ ctime: run.lastAuth.ctime, cusec: run.lastAuth.cusec + 1, subkey: 'none' }),
    );
    await expect(verifyApRep(run.clientSvcKey, wrongEcho.raw, run.lastAuth)).rejects.toThrow(/timestamp mismatch/i);

    const tampered = (run.apRep as Uint8Array).slice();
    tampered[tampered.length - 1] ^= 1;
    await expect(verifyApRep(run.clientSvcKey, tampered, run.lastAuth)).rejects.toThrow(/HMAC/i);
  });

  it('retains a future-edge authenticator until it leaves the full skew window', async () => {
    const future = now + 5 * MIN;
    const run = await runKerberosV5(kdc, service, 'alice', 'correct-horse-battery-staple', future, now);
    expect(run.apAccepted).toBe(true);
    const replayed = await replayApReq(
      service,
      run.serviceTicket,
      run.lastAuth.cname,
      run.clientSvcKey,
      run.lastApReq as Uint8Array,
      now + 6 * MIN,
    );
    expect(replayed.accepted).toBe(false);
    expect(replayed.reason).toBe('replay cache hit');
  });

  it('rejects the wrong password at the AS exchange', async () => {
    await expect(runKerberosV5(kdc, service, 'alice', 'wrong-password', now)).rejects.toThrow();
  });

  it('accepts a client clock within +/-5 minutes of the KDC', async () => {
    for (const off of [-4, 0, 4]) {
      const k = await freshKdc();
      const s = freshService(k);
      const run = await runKerberosV5(k, s, 'alice', 'correct-horse-battery-staple', now + off * MIN, now);
      expect(run.apAccepted, `offset ${off}min`).toBe(true);
    }
  });

  it('rejects a client clock skewed beyond 5 minutes at the TGS or AP check', async () => {
    for (const off of [6, 15, -6, -30]) {
      const k = await freshKdc();
      const s = freshService(k);
      await expect(
        runKerberosV5(k, s, 'alice', 'correct-horse-battery-staple', now + off * MIN, now),
        `offset ${off}min`,
      ).rejects.toThrow(/skew/i);
    }
  });

  it('rejects a replayed AP-REQ (same cname/ctime/cusec)', async () => {
    const run = await runKerberosV5(kdc, service, 'alice', 'correct-horse-battery-staple', now);
    expect(run.apAccepted).toBe(true);
    const { cname, ctime, cusec } = run.lastAuth;
    const replayKey = `${service.name}:${service.realm}:${cname}:${ctime}:${cusec}`;
    // The accepted AP-REQ is now in the replay cache; the exact same authenticator must be refused.
    expect(service.hasReplay(replayKey)).toBe(true);
  });

  it('re-submits the captured AP-REQ bytes: the crypto verifies, freshness refuses', async () => {
    const run = await runKerberosV5(kdc, service, 'alice', 'correct-horse-battery-staple', now);
    expect(run.apAccepted).toBe(true);
    expect(run.lastApReq).toBeDefined();

    const replayed = await replayApReq(
      service,
      run.serviceTicket,
      run.lastAuth.cname,
      run.clientSvcKey,
      run.lastApReq as Uint8Array,
      run.serviceNowMs,
    );

    // The service really decrypted the resubmitted ciphertext and its HMAC
    // verified — the rejection is a freshness decision, not a crypto failure.
    expect(replayed.cryptoVerified).toBe(true);
    expect(replayed.accepted).toBe(false);
    expect(replayed.reason).toBe('replay cache hit');
    // And the bytes really were the captured ones, not a fresh authenticator.
    expect(replayed.apReqCipher).toEqual(run.lastApReq);
    expect(replayed.records[0].bytesHex).toBe(
      Array.from(run.lastApReq as Uint8Array).map((b) => b.toString(16).padStart(2, '0')).join(''),
    );
  });

  it('accepts the same ciphertext against a service that has not seen it', async () => {
    // Control for the test above: the bytes are valid, so a service with an
    // empty replay cache accepts them. The rejection above is the cache, not
    // a mangled ciphertext.
    const run = await runKerberosV5(kdc, service, 'alice', 'correct-horse-battery-staple', now);
    const twin = new ServicePrincipal(service.name, service.realm, service.keyHex);
    const replayed = await replayApReq(
      twin,
      run.serviceTicket,
      run.lastAuth.cname,
      run.clientSvcKey,
      run.lastApReq as Uint8Array,
      run.serviceNowMs,
    );
    expect(replayed.cryptoVerified).toBe(true);
    expect(replayed.accepted).toBe(true);
  });
});

describe('Pre-authentication (PA-ENC-TIMESTAMP)', () => {
  const now = 1_700_000_000_000;
  const HOUR = 60 * 60 * 1000;

  it('refuses an AS-REQ with no PA-DATA when the account requires pre-auth', async () => {
    const kdc = new KeyDistributionCenter('LAB.EXAMPLE');
    await kdc.registerUser('alice', 'correct-horse-battery-staple');
    expect(kdc.requiresPreauth('alice')).toBe(true);
    await expect(kdc.issueAsRep('alice', 'n', now, 8 * HOUR)).rejects.toThrow(KDC_ERR_PREAUTH_REQUIRED);
  });

  it('rejects a valid encrypted timestamp mislabeled as another PA-DATA type', async () => {
    const kdc = new KeyDistributionCenter('LAB.EXAMPLE');
    await kdc.registerUser('alice', 'correct-horse-battery-staple');
    const key = await kdc.buildClientKey('alice');
    const stamp = await encryptAes256CtsHmacSha196(
      key,
      1,
      jsonBytes({ patimestamp: now, pausec: 0 }),
    );
    const mislabeled: PaEncTimestamp = { padataType: 99, cipher: stamp.raw };
    await expect(kdc.issueAsRep('alice', 'n', now, 8 * HOUR, mislabeled)).rejects.toThrow(/PADATA_TYPE_NOSUPP/i);
  });

  it('stores the derived long-term key rather than the plaintext password', async () => {
    const kdc = new KeyDistributionCenter('LAB.EXAMPLE');
    await kdc.registerUser('alice', 'correct-horse-battery-staple');
    const account = kdc.users.get('alice') as unknown as Record<string, unknown>;
    expect(account).not.toHaveProperty('password');
    expect(account.key).toBeInstanceOf(Uint8Array);
    expect((account.key as Uint8Array)).toHaveLength(32);
  });

  it('sets pre-authent on the TGT only when pre-auth actually happened', async () => {
    const kdc = new KeyDistributionCenter('LAB.EXAMPLE');
    await kdc.registerUser('alice', 'correct-horse-battery-staple');
    await kdc.registerUser('legacy', 'weak', { requirePreauth: false });
    const service = freshService(kdc);

    const run = await runKerberosV5(kdc, service, 'alice', 'correct-horse-battery-staple', now);
    expect(run.preauthenticated).toBe(true);
    const tgtBody = await kdc.decryptTgt(run.tgt);
    expect(tgtBody.flags).toContain('pre-authent');

    // The pre-auth-less path must not claim the flag it did not earn.
    const roastable = await kdc.issueAsRep('legacy', 'n', now, 8 * HOUR);
    expect(roastable.preauthenticated).toBe(false);
    const roastableBody = await kdc.decryptTgt(roastable.tgt);
    expect(roastableBody.flags).not.toContain('pre-authent');
  });

  it('propagates pre-authent to the service ticket instead of asserting it', async () => {
    const kdc = new KeyDistributionCenter('LAB.EXAMPLE');
    await kdc.registerUser('alice', 'correct-horse-battery-staple');
    const service = freshService(kdc);
    const run = await runKerberosV5(kdc, service, 'alice', 'correct-horse-battery-staple', now);
    const stClear = await decryptAes256CtsHmacSha196(
      Uint8Array.from((service.keyHex.match(/../g) ?? []).map((h) => Number.parseInt(h, 16))),
      2,
      run.serviceTicket.cipher,
    );
    const stBody = JSON.parse(new TextDecoder().decode(stClear)) as { flags: string[] };
    expect(stBody.flags).toContain('pre-authent');
  });

  it('separates a skewed PA-ENC-TIMESTAMP from one that did not decrypt', async () => {
    // MIT krb5 does not collapse these into one answer. The encrypted-timestamp
    // verifier calls krb5_check_clockskew (src/kdc/kdc_preauth_encts.c), which
    // returns KRB5KRB_AP_ERR_SKEW -- error code 37 -- and filter_preauth_error
    // (src/kdc/kdc_preauth.c) passes that code through to the client instead of
    // reporting KDC_ERR_PREAUTH_FAILED. The wrong key keeps PREAUTH_FAILED.
    const kdc = new KeyDistributionCenter('LAB.EXAMPLE');
    await kdc.registerUser('alice', 'correct-horse-battery-staple');
    const clientKey = await stringToKeyAes256(
      'correct-horse-battery-staple',
      'LAB.EXAMPLEalice',
    );
    const stamp = (atMs: number) =>
      new TextEncoder().encode(JSON.stringify({ patimestamp: atMs, pausec: 0 }));

    const skewed = await encryptAes256CtsHmacSha196(clientKey, 1, stamp(now - 6 * MIN));
    await expect(
      kdc.issueAsRep('alice', 'n', now, 8 * HOUR, { padataType: 2, cipher: skewed.raw }),
    ).rejects.toThrow(KRB_AP_ERR_SKEW);

    const wrongKey = await stringToKeyAes256('not-the-password', 'LAB.EXAMPLEalice');
    const undecryptable = await encryptAes256CtsHmacSha196(wrongKey, 1, stamp(now));
    await expect(
      kdc.issueAsRep('alice', 'n', now, 8 * HOUR, { padataType: 2, cipher: undecryptable.raw }),
    ).rejects.toThrow(KDC_ERR_PREAUTH_FAILED);
  });

  it('is what stands between an account and AS-REP roasting', async () => {
    // With pre-auth off, an unauthenticated request yields password-derived
    // ciphertext, and the right password is confirmed by the HMAC verifying.
    const realm = 'LEGACY.EXAMPLE';
    const kdc = new KeyDistributionCenter(realm);
    await kdc.registerUser('svc-legacy', 'weak-password', { requirePreauth: false });

    const rep = await kdc.issueAsRep('svc-legacy', 'attacker-nonce', now, 8 * HOUR);
    const wrong = await stringToKeyAes256('not-the-password', `${realm}svc-legacy`);
    await expect(decryptAes256CtsHmacSha196(wrong, 3, rep.encPartForClient)).rejects.toThrow();

    const right = await stringToKeyAes256('weak-password', `${realm}svc-legacy`);
    await expect(decryptAes256CtsHmacSha196(right, 3, rep.encPartForClient)).resolves.toBeDefined();
  });
});
