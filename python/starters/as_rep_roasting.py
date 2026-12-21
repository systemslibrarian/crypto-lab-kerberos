def recover(oracle) -> str:
    info = oracle.info()
    print("realm:   ", info["realm"])
    print("accounts:", info["accounts"])
    print("words:   ", len(info["words"]), "words, the first is", info["words"][0])

    # Ask the KDC for a login reply for the first account.
    account = info["accounts"][0]
    reply = oracle.as_req(account)
    if reply["error"]:
        print("the KDC refused:", reply["error"])
    else:
        print("the KDC sent a reply for", account, "with", len(reply["enc_part"]), "encrypted bytes")

    # TODO: find the account that does not require pre-authentication,
    # and find its password in info["words"].
    # oracle.string_to_key() and oracle.decrypt() are free. They ask the KDC nothing.
    # For now this returns a text that is nobody's password, so it wins no games.
    return "not found"
