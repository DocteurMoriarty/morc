from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.exceptions import InvalidSignature


class Dilithium:
    """
    Wrapper around ML-DSA-87, corresponding to the Dilithium5 security level.

    ML-DSA is used here for digital signatures:
    - the private key signs messages;
    - the public key verifies signatures.
    """
    def __init__(self) -> None:
        self.__private_key: mldsa.MLDSA87PrivateKey = mldsa.MLDSA87PrivateKey.generate()
        self.__public_key: mldsa.MLDSA87PublicKey = self.__private_key.public_key()

    def sign(self, message: bytes, context: bytes) -> bytes:
        """
        Sign a message using the private key.

        The context provides domain separation between
        different uses of the same signing key.
        """
        return self.__private_key.sign(message, context=context)

    def verify(self, signature: bytes, message: bytes, context: bytes) -> bool:
        """
        Verify that a signature matches the message,
        public key, and provided context.

        Returns True if the signature is valid,
        or False if the signature is invalid.
        """
        try:
            self.__public_key.verify(
                signature,
                message,
                context=context
            )
            return True

        except InvalidSignature:
            return False