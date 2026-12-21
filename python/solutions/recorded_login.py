def recover(oracle) -> str:
    info = oracle.info()

    # The KDC refuses you here, because every account requires pre-authentication.
    # But the owner of this account logged in, and that request contained the current
    # time, encrypted with the key made from the password.
    login = info["recorded_login"]
    keys = oracle.string_to_key(info["words"], info["realm"] + login["account"])

    # This message has a check value inside as well, so you can test every word on it.
    # Only the key usage number is different: 1 instead of 3.
    plaintexts = oracle.decrypt(keys, 1, login["enc_timestamp"])
    for word, plaintext in zip(info["words"], plaintexts):
        if plaintext:
            print("the login request says:", plaintext.decode())
            return word

    return "not found"
