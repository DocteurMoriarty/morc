from scapy.layers.l2 import ARP
import ipaddress

# TODO comment all function

class Arp:
    def __init__(
        self, 
        hwsrc: str, 
        psrc: str, 
        hwdst: str, 
        pdst: str,
        hwtype: int = 1, 
        ptype: int = 0x0800, 
        hwlen: int = 6, 
        plen: int = 4, 
        op: int = 1
    ) -> None:

        self.__hwtype = hwtype
        self.__ptype = ptype
        self.__hwlen = hwlen
        self.__plen = plen
        self.__op = op
        self.__hwsrc = hwsrc
        self.__psrc = psrc
        self.__hwdst = hwdst
        self.__pdst = pdst


        self.packet = ARP(
            hwtype=self.__hwtype,
            ptype=self.__ptype,
            hwlen=self.__hwlen,
            plen=self.__plen,
            op=self.__op,
            hwsrc=self.__hwsrc,
            psrc=self.__psrc,
            hwdst=self.__hwdst,
            pdst=self.__pdst,
        )

    def encode(self) -> bytes:
        return (
            self.__hwtype.to_bytes(2, "big")
            + self.__ptype.to_bytes(2, "big")
            + self.__hwlen.to_bytes(1, "big")
            + self.__plen.to_bytes(1, "big")
            + self.__op.to_bytes(2, "big")
            + bytes.fromhex(self.__hwsrc.replace(":", ""))
            + ipaddress.IPv4Address(self.__psrc).packed
            + bytes.fromhex(self.__hwdst.replace(":", ""))
            + ipaddress.IPv4Address(self.__pdst).packed
        )

    @classmethod
    def decode(cls, data: bytes) -> "Arp":
        if len(data) < 28:
            raise ValueError("ARP packet is too short")

        hwtype = int.from_bytes(data[0:2], "big")
        ptype = int.from_bytes(data[2:4], "big")
        hwlen = data[4]
        plen = data[5]
        op = int.from_bytes(data[6:8], "big")

        hwsrc = ":".join(f"{byte:02x}" for byte in data[8:14])
        psrc = str(ipaddress.IPv4Address(data[14:18]))

        hwdst = ":".join(f"{byte:02x}" for byte in data[18:24])
        pdst = str(ipaddress.IPv4Address(data[24:28]))

        return cls(
            hwsrc=hwsrc,
            psrc=psrc,
            hwdst=hwdst,
            pdst=pdst,
            hwtype=hwtype,
            ptype=ptype,
            hwlen=hwlen,
            plen=plen,
            op=op,
        )