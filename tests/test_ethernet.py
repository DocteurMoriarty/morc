from protocols.links.ethernet import Ethernet
import pytest

def test_encode_decode():
    original = Ethernet(
        src=b"\x02\x11\x22\x33\x44\x55",
        dst=b"\x02\xaa\xbb\xcc\xdd\xee",
        payload=b"HELLO",
        ether_type=0x88B5,
    )

    raw = original.encode()
    decoded = Ethernet.decode(raw)

    assert decoded.src == original.src
    assert decoded.dst == original.dst
    assert decoded.ether_type == original.ether_type
    assert decoded.payload == original.payload

def test_ethernet_rejects_short_frame():
    with pytest.raises(ValueError):
        Ethernet.decode(b"\x00" * 13)