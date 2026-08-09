from scapy.layers.inet import IP

help(IP)

class Ip:
    def __init__(
        self,
        version: int = 4,
        ihl: int | None = None,
        tos: int = 0,
        length: int | None = None,
        identification: int = 1,
        flags: int = 0,
        fragment_offset: int = 0,
        ttl: int = 64,
        protocol: int = 0,
        checksum: int | None = None,
        src: str = "0.0.0.0",
        dst: str = "0.0.0.0",
        options: bytes = b"",
        payload: bytes = b"",
    ) -> None:
        pass

        # TODO
        

