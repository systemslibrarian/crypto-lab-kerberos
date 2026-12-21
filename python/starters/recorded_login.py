def recover(oracle) -> str:
    info = oracle.info()
    login = info["recorded_login"]
    print("realm:         ", info["realm"])
    print("account:       ", login["account"])
    print("encrypted time:", login["enc_timestamp"].hex())

    # The KDC refuses every request without pre-authentication in this exercise.
    reply = oracle.as_req(login["account"])
    print("the KDC says:  ", reply["error"])

    # TODO: find the password of the recorded account in info["words"].
    # For now this returns a text that is nobody's password, so it wins no games.
    return "not found"
