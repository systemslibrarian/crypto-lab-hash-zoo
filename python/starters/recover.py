def recover(oracle) -> bytes:
    # info() is a dict. message_block (the AES key m) and target (y) are 16 bytes each.
    info = oracle.info()
    print("message block m:", info["message_block"].hex())
    print("target y:       ", info["target"].hex())

    # You may call oracle.inverse(block) exactly once. It takes 16 bytes and
    # returns 16 bytes: one AES-128 decryption under this game's key m.

    # TODO: find the 16-byte input x with AES_m(x) = y, and return it as bytes.
    return bytes(16)
