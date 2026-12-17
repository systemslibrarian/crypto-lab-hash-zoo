def recover(oracle) -> bytes:
    info = oracle.info()
    return oracle.inverse(info["target"])
