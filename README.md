# crypto-lab-kerberos

## What It Is

Kerberos (RFC 4120) is a trusted-third-party authentication protocol developed at MIT's Project Athena (announced in May 1983) and first published in 1988 (Steiner, Neuman and Schiller, USENIX Winter 1988). This demo walks two lineages that share one 1978 paper. The first is the public-key Needham-Schroeder protocol (1978), Lowe's attack on it and the one-line fix (1995). The second is Kerberos v5 with AES-256-CTS-HMAC-SHA1 (RFC 3962), which descends from the same paper's shared-key protocol via the Denning-Sacco timestamp modification (RFC 4120 §1) — specified in RFC 1510 (September 1993), two years before Lowe's attack, and superseded by RFC 4120 (July 2005). The security model assumes a trusted Key Distribution Center (KDC) and synchronized clocks across all principals.

In the **Challenge**, students write a password guessing attack in Python. The first exercise attacks an account that does not require pre-authentication (AS-REP roasting). The second attacks one recorded login, when every account requires pre-authentication.

**Standards/history reviewed 15 November 2026:** this README, the in-app timeline rail, the hero and the threat-panel group heading previously presented a single "47-year arc: Needham-Schroeder (1978) → the Lowe attack (1995) → Kerberos v5" in which "each era exists because the previous one broke". That was wrong in three ways. Kerberos v5 predates Lowe's attack: [RFC 1510](https://www.rfc-editor.org/info/rfc1510) is dated September 1993, and Lowe's paper is "An attack on the Needham-Schroeder public-key authentication protocol", Information Processing Letters 56(3), November 1995 ([doi:10.1016/0020-0190(95)00144-2](https://doi.org/10.1016/0020-0190(95)00144-2)). Lowe's attack is on the *public-key* Needham-Schroeder protocol — his title says so — whereas [RFC 4120 §1](https://www.rfc-editor.org/rfc/rfc4120.html#section-1) says "The Kerberos model is based in part on Needham and Schroeder's trusted third-party authentication protocol [NS78] and on modifications suggested by Denning and Sacco [DS81]", and §1.1 that Kerberos authenticates "by using conventional (shared secret key) cryptography". So the attack that shaped Kerberos is Denning and Sacco's — "Timestamps in Key Distribution Protocols", Communications of the ACM 24(8), August 1981 ([doi:10.1145/358722.358740](https://doi.org/10.1145/358722.358740)), whose abstract shows "that key distribution protocols with timestamps prevent replays of compromised keys" — and it was missing, while Lowe's, which did not shape Kerberos, stood in its place. Needham and Schroeder's paper is "Using Encryption for Authentication in Large Networks of Computers", Communications of the ACM 21(12), December 1978 ([doi:10.1145/359657.359659](https://doi.org/10.1145/359657.359659)); its abstract notes that "Both conventional and public-key encryption algorithms are considered as the basis for protocols." The four runnable eras are unchanged; every claim that one led to the next has been removed, and the Kerberos entry now carries its own lineage and dates. The same paragraph also said Kerberos "descended from MIT's 1988 Athena project": MIT's own [Athena history](https://web.mit.edu/acs/athena.html) records that "In May 1983, MIT announced the establishment of a five-year program to explore new, innovative uses of computing in the MIT curriculum" and that "Project Athena, as the program was called, arose from this concern"; 1988 is the year of the first Kerberos paper — Steiner, Neuman and Schiller, "Kerberos: An Authentication Service for Open Network Systems", USENIX Winter Conference, Dallas, February 1988, as cited by RFC 4120 [SNS88] and by [MIT's Kerberos papers page](https://web.mit.edu/kerberos/papers.html). (The ACM and Elsevier abstract pages refused automated fetches with HTTP 403; the bibliographic facts and abstract sentences above come from the Crossref records the publishers deposited for those DOIs, cross-checked against the RFC 4120 reference list.)

## When to Use It

- Enterprise single sign-on with a central identity authority - what Active Directory and FreeIPA actually run on.
- Environments where every client can reach the KDC but not every service can reach every identity provider - the TGT caches authenticated sessions.
- Cross-realm trust with explicit delegation - a structured answer to the "one federation to rule them all" problem.
- Do NOT use Kerberos when clients can't sync to within 5 minutes of the KDC - skew failures are unforgiving.
- Do NOT use Kerberos-only for internet-scale authentication - token-based protocols (OIDC, OAuth) compose better with HTTP.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-kerberos](https://systemslibrarian.github.io/crypto-lab-kerberos/)**

Users can step through the original Needham-Schroeder flow, watch the Lowe attack succeed against it, then apply Lowe's fix and watch **the same relay re-run against the patched protocol** — Mallory is still on the wire, Bob still answers, and Alice aborts at message 2 on the identity mismatch. From there, run a protocol-shaped Kerberos v5 AS/TGS/AP teaching model with real AES-256-CTS-HMAC-SHA1 encrypted tickets, pre-authentication, mandatory request/reply bindings represented by the model, and a replay button that re-submits the captured AP-REQ bytes verbatim. The clock can be skewed live to watch replay and expiration defenses fire.

The lab is built as a clickable timeline of four eras. The first three are one story — protocol published, attack found, one-line fix. Kerberos is not the redesign that followed: it comes from the shared-key side of the same 1978 paper, hardened by Denning-Sacco timestamps, and its v5 specification (RFC 1510, 1993) predates Lowe's attack. The rail says so on screen. Teaching aids layered on top for a first-time reader:

1. **Timeline + message flow** — pick an era (Needham-Schroeder (public-key) 1978, Lowe attack 1995, Lowe fix 1995, Kerberos v5 1993 → 2005) and watch its swimlane play out message by message.
2. **Lowe re-seal capsule** — when Mallory relays a message, an on-screen capsule shows the outer public-key envelope changing (`_pkM` → `_pkB`) while the sealed inner secret stays untouched, making "relay without decrypting" visible.
3. **Crypto-changed signpost** — an anchored banner fires the moment you enter the Kerberos scenario, naming the shift from per-party public keys to a trusted KDC with symmetric session keys — and the change of lineage, from the public-key protocol Lowe broke to the shared-key protocol Kerberos actually descends from (RFC 4120 §1).
4. **Three-exchange orientation card** — a "why three round-trips" primer (AS / TGS / AP) shown before the six-message flow, so the complexity is sequenced, not dumped.
5. **Grouped threat model** — the attack outcomes are grouped by the defense that stops them (replay / clock skew / ticket expiry / key theft / the public-key Needham-Schroeder flaw), each an expandable card with "what an attacker tries" vs "what stops them", and hoverable definitions for terms like Kerberoasting, pass-the-ticket, and AS-REP roasting.
6. **Self-teaching clock slider** — the ±5-minute tolerance is marked on the track with a live "within tolerance / SKEW" badge, so the skew defense is discoverable by dragging rather than only after a failure.
7. **In-app scope panel** — an on-screen statement of what the demo models faithfully, what it deliberately omits (ASN.1/DER, cross-realm, the PAC), and where exactness is compressed, so the limits are visible without reading the source.
8. **Challenge** — write your own offline password guessing attack in Python, measure how often it works over fresh games, and find out what pre-authentication changes and what it does not change.

Every outcome shown is computed live in the browser, but not every card executes a complete RFC exchange: the app labels its arithmetic-only lifetime illustrations and its JSON protocol model explicitly. Concretely:

- The **Lowe fix** scenario runs Mallory's relay against the fixed protocol and reports whether Alice aborted — it is not an attacker-free run relabelled as a defense.
- **Replay last AP-REQ** re-submits the captured authenticator ciphertext to the service, which decrypts it and verifies its HMAC-SHA1-96 before refusing it on freshness. It is not a cache lookup.
- The **ticket-expiry** and **pass-the-ticket** cards are time-window illustrations over the current service-ticket lifetime; the main AP flow separately executes the actual service-side lifetime check. **AS-REP roasting** is demonstrated by issuing an AS-REP for a pre-auth-disabled account and cracking its `enc-part` from a dictionary in the browser.
- **Pre-authentication** (PA-ENC-TIMESTAMP, key usage 1) is implemented and verified by the KDC, so the `pre-authent` ticket flag in the inspector is earned rather than decorative — and the roastable account is the exhibit for what happens without it.

## Challenge: Find a Password Offline in Python

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-kerberos/#challenge) lets
students write and run Python in the page. It has two exercises, both at intermediate level.

| Exercise | What the program receives | What it must return |
| --- | --- | --- |
| AS-REP roasting | the KDC's answers to its login requests. One of the four accounts does not require pre-authentication, so the KDC sends a login reply for it to anyone who asks. | the password of that account |
| Recorded login | one recorded login request. All four accounts require pre-authentication, so the request contains the current time, encrypted with the key made from the password. | the password of the recorded account |

Every game makes a new realm with four new accounts. Each password is one of the 100 weak words
in [`python/wordlist.txt`](python/wordlist.txt), which the program receives as well. A game is
won only when the key made from the returned password decrypts the login message: the `enc-part`
of the login reply (key usage 3) in the first exercise, the encrypted time (key usage 1) in the
second. On average, one guess from the list is right in 1 game out of 100.

A program may send 8 login requests in one game. Making keys and testing them asks the KDC
nothing, so these calls are free. They take up to 100 passwords or keys at once. A game allows
256 free calls in total, and `info()` counts as one of them too.

The page counts wins over 10 to 20 fresh games and shows the success rate with a 95%
interval. Predicted results, which the browser tests check:

- The two worked solutions win every game. The starters win none.
- A program that tests the words on the ticket instead of the `enc-part` wins none, because the
  KDC encrypts the ticket with its own random key.
- The solution of the first exercise wins none in the second one, because the KDC sends no login
  reply without pre-authentication. The recorded login can still be tested, so pre-authentication
  does not make a weak password strong
  ([RFC 4120 §10](https://www.rfc-editor.org/rfc/rfc4120.html#section-10)).

An exception, a wrong return type or a timeout stops the run as an error and is never counted as
a win. The result is about this toy KDC and its word list. It does not say how safe a real
password is.

The KDC, the login exchange and the encryption are the same code that the exhibits use, in
`src/principals/`, `src/protocols/` and `src/crypto/`. The rules of the game are in
`src/challenge/offline-guessing.ts`. Python runs in the browser with Pyodide, which is served
from this site and is loaded only when you first run a program.

**Python kit.** The panel links to `kerberos-python-kit.zip`, which plays the same games on your
own computer. It needs Python 3.10 or newer and nothing else. Its source is in
[`python/`](python/), with its own [README](python/README.md).

## Scope and Limitations

The same statement is shown in the app itself, in the **What this demo is, and is not** panel.

- **The cryptography is real; the encoding is not.** aes256-cts-hmac-sha1-96 (etype 18), the RFC 3961 DK/DR derivation, and the RFC 4120 key usage numbers are implemented as specified. The PBKDF2 count 4096 is RFC 3962's legacy/default-when-parameters-are-absent interpretation, not current password-hardening guidance. Ticket bodies, authenticators, and everything shown under "Raw bytes" are **JSON** that is then encrypted — RFC 4120 puts ASN.1/DER on the wire.
- **One realm.** No cross-realm referrals, no inter-realm krbtgt, no trust hierarchy.
- **No PAC.** The Active Directory authorization-data blob and its signatures are absent, so nothing here shows how Kerberos carries authorization rather than authentication.
- **Pre-authentication is PA-ENC-TIMESTAMP only.** No PKINIT, no FAST armoring, no hardware or OTP pre-auth types. The AS exchange is modelled on the KDC clock, so the clock slider demonstrates the required skew checks at the TGS and AP exchanges; a real KDC would also reject a skewed AS-REQ — MIT krb5 answers that one with `KRB_AP_ERR_SKEW` (code 37) and reserves `KDC_ERR_PREAUTH_FAILED` for a timestamp that did not decrypt.
- **No network, no ccache.** No port 88, no DNS SRV discovery, no on-disk credential cache — the `klist -e` inspector is a rendering. Etype 18 is retained as a historical/interoperability profile; RFC 8009 etype 20 is the modern AES-256/HMAC-SHA-384 comparison. There is one etype, one kvno, no negotiation or key rotation.
- **Teaching JavaScript, not production secret handling.** The AES/HMAC code and full-byte tag comparison do not establish a platform constant-time guarantee. JavaScript strings, derived keys, decrypted JSON, and awaited intermediate values cannot be reliably zeroized. Published vectors prove byte-level interoperability, not timing resistance, dependency-wide audit coverage, or memory erasure.
- The 1978/1995 scenarios use **RSA-OAEP** because that is what the browser offers; Needham-Schroeder predates OAEP, and the relay property the attack turns on is unaffected by the padding.

## What Can Go Wrong

- **Clock skew** - if a client drifts beyond the KDC's tolerance (commonly around 5 minutes), authentication fails outright because timestamps anchor the replay and expiry defenses.
- **KDC compromise** - the KDC is a single point of trust; theft of the krbtgt key lets an attacker mint arbitrary tickets ("golden ticket") for any principal.
- **Replay without a working replay cache** - captured authenticators can be replayed within their lifetime if the service does not retain and check them.
- **Weak principal passwords** - service and account keys derived from weak passwords are exposed to offline cracking of pre-auth data and service tickets (Kerberoasting-style attacks).
- **Ticket theft** - a ticket alone is insufficient; stolen usable credential material (the ticket together with its session key) lets an attacker construct fresh authenticators and may be reused in pass-the-ticket attacks until expiry.

## Real-World Usage

- **Microsoft Active Directory** uses Kerberos v5 as its primary domain authentication protocol.
- **MIT Kerberos** and **Heimdal** are the reference open-source implementations.
- **FreeIPA / Red Hat IdM** builds enterprise identity management on a Kerberos KDC.
- **Hadoop, NFSv4, and other services** authenticate via Kerberos through GSSAPI/SPNEGO.
- **Standards** - RFC 4120 specifies Kerberos v5; RFC 3962 adds the historical AES-CTS-HMAC-SHA1 encryption types used here; RFC 8009 defines the AES/HMAC-SHA2 comparison profile, including etype 20.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-kerberos
cd crypto-lab-kerberos
npm install
npm run dev
```

## Build & Verify

```bash
npm test                          # unit tests and the Python kit tests
npm run build                     # type check and production build
npm run test:a11y                 # browser and accessibility tests on that build
npm run test:challenge-mutations  # proves that the Challenge tests notice a broken rule
```

- **118 unit tests**, 11 of them for the Challenge.
- **17 tests for the Python kit**, which has its own separate Python version of the KDC and of
  the encryption.
- **32 browser tests**. They run real Python in the page, and they check the panel after a
  finished run and after an error for accessibility problems.
- **74 deliberate mistakes** in the rules of the Challenge, applied one at a time. Each one
  changes the production build and makes a named test fail. The measured hashes are in
  `mutation-evidence-challenge.json`.

`python/fixtures/offline-guessing.json` holds the keys, messages and verdicts that the page and
the kit must both reproduce. It contains published values from RFC 3961, RFC 3962 and MIT
Kerberos. The example game was made with the MIT Kerberos library and checked again with the
OpenSSL command line, not with this lab's code.
A table of unusual calls and answers, written by hand from the rules, makes sure that the page and the
kit decide them alike.

## Why You Can Trust the Crypto

The cryptography is not a simulation, and it is not merely self-consistent — its
byte-level results are validated against **published RFC known-answer vectors**.
That does not make this JavaScript implementation constant-time or production-safe:

- **n-fold** — every vector in RFC 3961 §A.1 (`test/nfold.test.ts`).
- **string-to-key** (PBKDF2 → n-fold → DR/DK) — the RFC 3962 §B sample
  vectors, including the high-iteration, block-size-boundary, and non-ASCII
  (g-clef) cases (`test/string2key.test.ts`).
- **PBKDF2-HMAC-SHA1** — cross-checked against Node's OpenSSL-backed
  implementation, an entirely independent code path.
- **AES-256 block cipher** — the FIPS-197 known-answer vector (`test/cts.test.ts`).
- **AES-CBC-CTS** — all six [RFC 3962 Appendix B](https://www.rfc-editor.org/rfc/rfc3962.html#appendix-B)
  ciphertext vectors, checked independently for encryption and decryption,
  including the final-two-block swap for aligned 32-, 48-, and 64-byte inputs
  (`test/cts.test.ts`).
- **Protocol behaviour** — the Lowe attack succeeds against Needham-Schroeder
  and the *same relay* is blocked by the one-line fix (both directions are
  asserted, so the test fails if either regresses); a captured AP-REQ
  re-submitted byte-for-byte still decrypts and HMAC-verifies but is refused on
  freshness; pre-authentication gates the AS-REP and the `pre-authent` flag; and
  the Kerberos clock-skew / replay / expiry defenses each fire
  (`test/protocols.test.ts`).

The same RFC 3962 §B string-to-key vector also runs live in the browser on every
page load (the **Self-check** panel), so visitors can watch the in-browser
derivation reproduce the published key. CI (`.github/workflows/deploy.yml`) runs the
type-checker and the full suite on every push and pull request, and the Pages deploy
names that job in `needs:`, so a failure ships nothing.

You can run the same checks locally:

```bash
npm run check    # type-check + full test suite
```

## Landing Page Card

- Category: Authentication Protocols
- Chips: Kerberos (RFC 4120) · Needham-Schroeder · Lowe Attack · AES-CTS-HMAC-SHA1
- One-line description: "Public-key Needham-Schroeder 1978 and the Lowe attack 1995, then Kerberos v5 - a separate lineage, from the shared-key Needham-Schroeder protocol via Denning-Sacco timestamps - with real AES-256-CTS-HMAC-SHA1 tickets, replay cache, clock skew, and the protocol Active Directory still runs on."

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Original Needham-Schroeder protocols.** Roger M. Needham, Michael D. Schroeder. Using Encryption for Authentication in Large Networks of Computers. Communications of the ACM 21(12), pp. 993-999, 1978. [doi:10.1145/359657.359659](https://doi.org/10.1145/359657.359659). Presents example protocols for setting up authenticated connections, with conventional (shared-key) encryption and an authentication server or with public-key encryption: the public-key protocol is the 1978 era that Lowe’s attack breaks, and the shared-key protocol is the one that RFC 4120 says Kerberos is based on in part.
- **Lowe’s attack and fix.** Gavin Lowe. Breaking and Fixing the Needham-Schroeder Public-Key Protocol Using FDR. Tools and Algorithms for the Construction and Analysis of Systems (TACAS 1996), Lecture Notes in Computer Science, pp. 147-166, 1996. [doi:10.1007/3-540-61042-1_43](https://doi.org/10.1007/3-540-61042-1_43). Uses the FDR model checker on a CSP model of the public-key Needham-Schroeder protocol to find an attack in which an intruder impersonates an honest party, and to check a fixed version: the relay of the Lowe attack era and the patch that the Lowe fix era runs against the same relay.
- **Timestamps against replayed keys.** Dorothy E. Denning, Giovanni Maria Sacco. Timestamps in Key Distribution Protocols. Communications of the ACM 24(8), pp. 533-536, 1981. [doi:10.1145/358722.358740](https://doi.org/10.1145/358722.358740). Considers communication keys that may be compromised and shows that key distribution protocols with timestamps prevent their replay: the modification of the shared-key protocol that RFC 4120 names beside Needham and Schroeder, and the reason the lab’s TGS and AP exchanges check timestamps against a clock-skew window.
- **Kerberos overview.** Clifford Neuman, Theodore Ts’o. Kerberos: An Authentication Service for Computer Networks. IEEE Communications Magazine 32(9), pp. 33-38, 1994. [doi:10.1109/35.312841](https://doi.org/10.1109/35.312841). Introduces Kerberos as cryptographic authentication for real-time network services such as remote login and file access, built so that an attacker listening to the network gains nothing that lets it claim another’s identity; a readable account of the service that the Kerberos v5 era models, before the detail of RFC 4120.
- **Kerberos version 5.** C. Neuman, T. Yu, S. Hartman, K. Raeburn. The Kerberos Network Authentication Service (V5). RFC 4120, 2005. [doi:10.17487/RFC4120](https://doi.org/10.17487/RFC4120). The protocol specification for tickets, authenticators and the KDC exchanges shown in the lab.
- **AES profile for Kerberos.** K. Raeburn. Advanced Encryption Standard (AES) Encryption for Kerberos 5. RFC 3962, 2005. [doi:10.17487/RFC3962](https://doi.org/10.17487/RFC3962). The AES encryption profile used by the lab’s Kerberos implementation.
- **Limitations of Kerberos.** Steven M. Bellovin, Michael Merritt. Limitations of the Kerberos Authentication System. ACM SIGCOMM Computer Communication Review 20(5), pp. 119-132, 1990. [doi:10.1145/381906.381946](https://doi.org/10.1145/381906.381946). Discusses weaknesses of the Kerberos protocol design, among them the replay of authenticators, the reliance on synchronized clocks and password-guessing attacks, and proposes solutions to some of them: the problems behind the replay and clock-skew cards, and the password guessing of AS-REP roasting and the Challenge.

<!-- END GENERATED FURTHER READING -->

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [PKI Chain](https://systemslibrarian.github.io/crypto-lab-pki-chain/)
- [WebAuthn](https://systemslibrarian.github.io/crypto-lab-webauthn/)
- [SSH Handshake](https://systemslibrarian.github.io/crypto-lab-ssh-handshake/)
- [OPAQUE Gate](https://systemslibrarian.github.io/crypto-lab-opaque-gate/)
- [Web of Trust](https://systemslibrarian.github.io/crypto-lab-web-of-trust/)

<!-- END GENERATED RELATED DEMOS -->

The page and these two lists share `src/reading.json` and `src/related.json`. Run `npm run reading:write` after editing either; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
