def recover(oracle) -> bytes:
    info = oracle.info()
    # TODO: reverse the stripped AES compression using the one inverse query.
    return bytes(info["block_bytes"])
