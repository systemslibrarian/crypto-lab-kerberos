# Kerberos Python kit

This kit plays the same games as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-kerberos/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/as_rep_roasting.py` and read it. It already asks the login server (the KDC) once.
2. Run it. It returns a text that is nobody's password, so it wins no games yet.

   ```sh
   python3 run_game.py starters/as_rep_roasting.py
   ```

3. Change the program until it wins. Then do the same with `starters/recorded_login.py`.

On Windows, type `py` instead of `python3`.

## The two exercises

| File | Your program receives | It must return |
| --- | --- | --- |
| `as_rep_roasting.py` | answers from the KDC. One of the four accounts does not require pre-authentication. | the password of that account |
| `recorded_login.py` | one recorded login request. All four accounts require pre-authentication. | the password of the recorded account |

Every game makes a new realm with four accounts. Each password is one of the 100 words in
`wordlist.txt`. Return the password as text (`str`, not bytes). You win when the key made from the
password you return decrypts the login message. On average, one guess from the list is right in
1 game out of 100.

Try your program for the first exercise in the second one as well, and compare the results:

```sh
python3 run_game.py starters/as_rep_roasting.py --exercise recorded-login
```

## The oracle

| Call | What it does |
| --- | --- |
| `oracle.info()` | returns a dictionary with `"realm"`, `"accounts"` and `"words"`. The second exercise adds `"recorded_login"`, with `"account"` and `"enc_timestamp"`. |
| `oracle.as_req(account)` | sends a login request without pre-authentication. Returns a dictionary with `"error"`, `"enc_part"` and `"ticket"`. When the KDC refuses, `"error"` says why and the other two are `None`. |
| `oracle.string_to_key(words, salt)` | makes one key from each password in a list. The salt is the realm followed by the account name, with nothing between them. |
| `oracle.decrypt(keys, key_usage, ciphertext)` | tries each key in a list. Returns a list with the plaintext for the right key and `None` for a wrong key. |

The key usage is a number that Kerberos gives to each kind of message: 3 for `"enc_part"` in a login
reply, 1 for the encrypted time in a login request.

You may send 8 login requests in one game. The other three calls are free, up to 256 together.
`oracle.string_to_key` and `oracle.decrypt` take up to 100 passwords or keys at once. One call with
the whole list is much faster than 100 calls with one word each.
A call that breaks a rule ends the game as an error, as on the page, even when your program catches
the error.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

## What is in the kit

- `starters/`: programs for you to finish.
- `solutions/`: one worked answer for each exercise. Try it yourself first.
- `wordlist.txt`: the 100 weak passwords.
- `oracle.py`: the toy KDC and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: the Kerberos and AES code and small helper functions. You do not need to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

The KDC here is a small teaching program that never uses a network. Its messages do not have the
format of real Kerberos messages.
