from scapy.layers.l2 import Ether

# TODO comment all function

class Ethernet:
    def __init__(
        self, 
        src: bytes, 
        dst: bytes, 
        payload: bytes, 
        ether_type: int = 0x88B5,
    ) -> None:
        if len(src) != 6:
            raise ValueError("Source MAC must be 6 bytes")

        if len(dst) != 6:
            raise ValueError("Destination MAC must be 6 bytes")

        if not 0 <= ether_type <= 0xFFFF:
            raise ValueError("EtherType must fit in 16 bits")
        self.__src = src
        self.__dst = dst
        self.__payload = payload
        self.__ether_type = ether_type

        self.packet = Ether(
            src=self.__src,
            dst=self.__dst,
            type=self.__ether_type,
        ) / payload

    @property
    def src(self) -> bytes:
        return self.__src

    @property
    def dst(self) -> bytes:
        return self.__dst

    @property
    def payload(self) -> bytes:
        return self.__payload

    @property
    def ether_type(self) -> int:
        return self.__ether_type

    def encode(self) -> bytes:
        return (
            self.__dst
            + self.__src
            + self.__ether_type.to_bytes(2, "big")
            + self.__payload
        )

    @classmethod
    def decode(cls, data: bytes) -> "Ethernet":
        if len(data) < 14:
            raise ValueError("Ethernet frame is too short")

        dst = data[0:6]
        src = data[6:12]
        ether_type = int.from_bytes(data[12:14], "big")
        payload = data[14:]

        return cls(
            src=src,
            dst=dst,
            payload=payload,
            ether_type=ether_type,
        )