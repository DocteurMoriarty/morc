import pytest

from protocols.network.arp import Arp


def test_encode_decode():
    original = Arp(
        hwsrc="02:11:22:33:44:55",
        psrc="192.168.1.10",
        hwdst="02:aa:bb:cc:dd:ee",
        pdst="192.168.1.1",
        hwtype=1,
        ptype=0x0800,
        hwlen=6,
        plen=4,
        op=1,
    )

    raw = original.encode()
    decoded = Arp.decode(raw)

    assert decoded.encode() == raw


def test_arp_size():
    arp = Arp(
        hwsrc="02:11:22:33:44:55",
        psrc="192.168.1.10",
        hwdst="00:00:00:00:00:00",
        pdst="192.168.1.1",
    )

    assert len(arp.encode()) == 28


def test_arp_request():
    arp = Arp(
        hwsrc="02:11:22:33:44:55",
        psrc="192.168.1.10",
        hwdst="00:00:00:00:00:00",
        pdst="192.168.1.1",
        op=1,
    )

    raw = arp.encode()

    assert raw[0:2] == b"\x00\x01"      
    assert raw[2:4] == b"\x08\x00"      
    assert raw[4] == 6                 
    assert raw[5] == 4      
    assert raw[6:8] == b"\x00\x01"


def test_arp_reply():
    arp = Arp(
        hwsrc="02:aa:bb:cc:dd:ee",
        psrc="192.168.1.1",
        hwdst="02:11:22:33:44:55",
        pdst="192.168.1.10",
        op=2,
    )

    raw = arp.encode()

    assert raw[6:8] == b"\x00\x02"


def test_decode_too_short():
    with pytest.raises(ValueError, match="ARP packet is too short"):
        Arp.decode(b"\x00" * 27)