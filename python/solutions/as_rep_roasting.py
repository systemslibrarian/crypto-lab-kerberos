def recover(oracle) -> str:
    info = oracle.info()

    for account in info["accounts"]:
        # Ask for a login reply without proving that you know the password.
        reply = oracle.as_req(account)
        if reply["error"]:
            continue  # This account requires pre-authentication. There is nothing to test.

        # The KDC encrypted enc_part with a key made from the password. Anyone can
        # make the key for a guess: the salt is the realm, then the account name.
        keys = oracle.string_to_key(info["words"], info["realm"] + account)

        # The message has a check value inside, and only the right key passes the check.
        # So the reply tells you which word is right. You never ask the KDC about a guess.
        plaintexts = oracle.decrypt(keys, 3, reply["enc_part"])
        for word, plaintext in zip(info["words"], plaintexts):
            if plaintext:
                print("the login reply says:", plaintext.decode())
                return word

    return "not found"
