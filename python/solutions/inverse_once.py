def recover(oracle) -> bytes:
    info = oracle.info()
    # The broken step is y = AES_m(x), with no feed-forward XOR.
    # Under a fixed key m, AES is a permutation: each output comes from exactly
    # one input, and decryption gives that input back.
    # So one decryption of the target y gives the hidden x.
    return oracle.inverse(info["target"])
