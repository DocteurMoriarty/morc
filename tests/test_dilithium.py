from crypto.asymmetric.dilithium import Dilithium

def test_sign_and_verify():
    dilithium = Dilithium()

    message = b"Hello, MORC"
    context = b"MORC-message-v1"

    signature = dilithium.sign(message, context)

    assert dilithium.verify(
        signature,
        message,
        context
    )


def test_modified_message_is_rejected():
    dilithium = Dilithium()

    message = b"Hello, MORC"
    context = b"MORC-message-v1"

    signature = dilithium.sign(message, context)

    assert not dilithium.verify(
        signature,
        b"Modified message",
        context
    )


def test_modified_signature_is_rejected():
    dilithium = Dilithium()

    message = b"Hello, MORC"
    context = b"MORC-message-v1"

    signature = dilithium.sign(message, context)

    modified_signature = bytearray(signature)
    modified_signature[0] ^= 1

    assert not dilithium.verify(
        bytes(modified_signature),
        message,
        context
    )


def test_wrong_context_is_rejected():
    dilithium = Dilithium()

    message = b"Hello, MORC"

    signature = dilithium.sign(
        message,
        b"MORC-message-v1"
    )

    assert not dilithium.verify(
        signature,
        message,
        b"MORC-other-context"
    )