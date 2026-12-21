import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import roastingSolution from '../python/solutions/as_rep_roasting.py?raw';
import recordedSolution from '../python/solutions/recorded_login.py?raw';
import roastingStarter from '../python/starters/as_rep_roasting.py?raw';
import recordedStarter from '../python/starters/recorded_login.py?raw';
import {
  BATCH_LIMIT,
  FREE_CALL_LIMIT,
  KEY_USAGE,
  REQUEST_LIMIT,
  WORDS,
  createOfflineGuessingChallenge,
} from './challenge/offline-guessing';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return ""; }';

const SUCCESS = `Success is the share of fresh games you won. A game counts as won only when the key made from the password you returned decrypts the login message. On average, one guess from the list is right in 1 game out of ${WORDS.length}. The result is about this toy KDC and its list of ${WORDS.length} weak passwords. It does not say how safe a real password is.`;

const INPUT_HINT = 'Return the password as text (str, not bytes), exactly as it is written in the word list.';

const HELPERS = 'oracle.string_to_key(words, salt) returns one key for each password in a list. oracle.decrypt(keys, key_usage, ciphertext) tries each key in a list and returns a list: the plaintext for the right key, None for a wrong key.';

const ROASTING_API = `def recover(oracle) -> str. oracle.info() returns a dictionary with "realm", "accounts" and "words". oracle.as_req(account) sends a login request without pre-authentication and returns a dictionary with "error", "enc_part" and "ticket". When the KDC refuses, "error" says why and the other two are None. ${HELPERS}`;

const RECORDED_API = `def recover(oracle) -> str. oracle.info() returns a dictionary with "realm", "accounts", "words" and "recorded_login", which is a dictionary with "account" and "enc_timestamp". oracle.as_req(account) sends a login request without pre-authentication, and the KDC refuses every one of them here. ${HELPERS}`;

const BUDGET = `${REQUEST_LIMIT} login requests to the KDC. The calls info(), string_to_key() and decrypt() are free, because they ask the KDC nothing. You may use up to ${FREE_CALL_LIMIT} of them, and string_to_key() and decrypt() take up to ${BATCH_LIMIT} passwords or keys at once. One call with the whole list is much faster than ${BATCH_LIMIT} calls with one word each.`;

const SALT_NOTE = 'Salt: the realm followed by the account name, with nothing between them. Because of the salt, the same password gives a different key for every account.';

export const roasting: StudentExercise<string> = {
  id: 'kerberos-as-rep-roasting',
  label: 'Find a password from a login reply that anyone can request (AS-REP roasting)',
  description:
    'One account does not require pre-authentication. For that account the KDC sends a login reply (AS-REP) to anyone who asks, and one part of the reply is encrypted with a key made from the password.',
  inputHint: INPUT_HINT,
  apiHint: ROASTING_API,
  metric: { kind: 'recovery', explanation: SUCCESS },
  card: {
    construction:
      'A toy KDC for one realm (one login domain) with four accounts. Three of them require pre-authentication: the login request (AS-REQ) must contain the current time, encrypted with the key made from the password. One account, a different one in every game, does not require it.',
    game:
      'Find the account that does not require pre-authentication, ask for its login reply, and find its password in the word list. You win when the key made from your answer decrypts "enc_part" of the reply.',
    budget: BUDGET,
    predict: `Before you run anything, decide how many login requests you need to test all ${WORDS.length} words.`,
    notes: [
      SALT_NOTE,
      `Key usage: Kerberos gives every kind of message its own number and mixes that number into the key. For "enc_part" in a login reply the number is ${KEY_USAGE['as-rep-roasting']}.`,
    ],
    links: [
      { href: 'https://doi.org/10.17487/RFC4120', label: 'RFC 4120, section 10: password guessing, and why to require pre-authentication' },
      { href: 'https://doi.org/10.17487/RFC3962', label: 'RFC 3962, section 4: how a password becomes a key' },
    ],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: roastingStarter, apiHint: ROASTING_API },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: roastingSolution,
    title: 'Ask once, then test every word on the reply',
    prediction: 'Every fresh game is won: 100% success.',
    explanation:
      'The way a key is made from a password is public, so your program can make the key for every word in the list. The reply contains a check value that only the right key passes, so it tells you which word is right. The KDC sent one reply and never saw a guess, so it cannot count wrong guesses or lock the account. The other three accounts show what pre-authentication does: the KDC sent no login reply, because your request did not prove that you know the password.',
  },
  createGame: () => createOfflineGuessingChallenge('as-rep-roasting'),
};

export const recordedLogin: StudentExercise<string> = {
  id: 'kerberos-recorded-login',
  label: 'Find a password from a recorded login (pre-authentication required)',
  description:
    'Now every account requires pre-authentication, so the KDC refuses you. But the owner of one account logged in, and you recorded the login request (AS-REQ) on its way to the KDC.',
  inputHint: INPUT_HINT,
  apiHint: RECORDED_API,
  metric: { kind: 'recovery', explanation: SUCCESS },
  card: {
    construction:
      'The same toy KDC, but all four accounts require pre-authentication. A login request must contain the current time, encrypted with the key made from the password. The KDC sends a login reply only when it can decrypt that time.',
    game:
      'You receive the encrypted time from one recorded login request. Find the password of that account in the word list. You win when the key made from your answer decrypts the encrypted time.',
    budget: BUDGET,
    predict:
      'Before you run anything, decide how often your program from the first exercise will win here. Then decide whether pre-authentication protects a weak password from someone who records a login.',
    notes: [
      SALT_NOTE,
      `Key usage: for the encrypted time in a login request the number is ${KEY_USAGE['recorded-login']}.`,
    ],
    links: [
      { href: 'https://doi.org/10.17487/RFC4120', label: 'RFC 4120, section 5.2.7.2: the encrypted time, and section 10: guessing on recorded messages' },
      { href: 'https://doi.org/10.17487/RFC3962', label: 'RFC 3962, section 4: how a password becomes a key' },
    ],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: recordedStarter, apiHint: RECORDED_API },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: recordedSolution,
    title: 'Test every word on the encrypted time',
    prediction: 'Every fresh game is won: 100% success. The solution of the first exercise wins no game here.',
    explanation:
      'Pre-authentication stopped the first attack, because the KDC sends no login reply to someone who only asks. But the proof is encrypted with the key made from the password, so you can test guesses on it as well. The attacker now has to record a real login instead of asking for a login reply. Pre-authentication does not make a weak password strong. If the owner used a long random password, it would not be on the list, and both attacks would find nothing.',
  },
  createGame: () => createOfflineGuessingChallenge('recorded-login'),
};

const QUICK_REFERENCE =
  'Keep the name <code>recover</code> and its parameter <code>oracle</code>. <code>recover(oracle)</code> returns one word of the list as text (<code>str</code>), not as bytes.';

export function mountKerberosChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  const workspace = mountStudentWorkspace(panel, {
    exercises: [roasting, recordedLogin],
    kind: 'Recover',
    level: 'Intermediate',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Find the password of a Kerberos account by testing a word list on one encrypted login message.',
    intro:
      'Kerberos makes a key from a password and encrypts login messages with that key. So anyone who has one of these messages can test guesses on it, without asking the login server (the KDC) again. You write this attack in Python, and then you find out what changes when the KDC requires pre-authentication, a proof that the sender knows the password. To watch the lab do the attack first, pick the scenario Kerberos v5 above and read the card “AS-REP roasting”.',
    rules: `Every game creates a new toy KDC with four invented accounts. Each password comes from the same public list of ${WORDS.length} weak passwords (the word list). On average, one guess from the list is right in 1 game out of ${WORDS.length}. You win a game when the key made from the password you return decrypts the login message. An exception, a wrong return type or a timeout stops the run as an error. It is never counted as a win.`,
    runtimeHint:
      'Every game starts your program again from the beginning, with new accounts and new passwords. Your Python and the toy KDC both run inside this page, and no real server is asked. A program that needs more than 4 seconds is stopped, and the next run starts clean.',
    traceHint:
      'This shows what your program asked, what it received, and which password was right.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Pick the scenario Kerberos v5 above and read the card “AS-REP roasting”. Name the part of the reply on which the lab tests its guesses.',
        'Write a program that returns the first word of the list without any test. Predict how often it wins in 20 games, then run it.',
        'Write the attack for the first exercise. Write down how many login requests the KDC received and how many words you tested.',
        'Run the same program in the second exercise without changing it. Explain why it wins no game.',
        'Finish the second exercise. Say what pre-authentication changed and what it did not change.',
      ],
      handIn: 'Hand in your two programs, the exported results and two sentences that answer the last step.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'kerberos-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'kerberos-challenge.json',
  });
  // The shared quick reference says that recover() returns bytes. In this lab it returns the password as text.
  for (const item of panel.querySelectorAll('#student-python-reference li')) {
    if (item.textContent?.includes('serialized bytes')) item.innerHTML = QUICK_REFERENCE;
  }
  // The shared panel names the box with the printed text like the section around it.
  // Screen readers list both, so give the box a name of its own.
  const printed = panel.querySelector('#student-output');
  printed?.removeAttribute('aria-labelledby');
  printed?.setAttribute('aria-label', 'Printed text');
  return workspace;
}
