from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from typing import Buffer


class Aes:
    """
    Provides AES-256-GCM encryption and decryption operations.

    This class encapsulates authenticated encryption using AES-GCM.
    """

    def __init__(
        self,
        key: bytes | None = None,
        header: bytes | None = None
    ) -> None:
        """
        Initialize an AES-256-GCM cipher.
        Args:
            key: 32-byte AES-256 key. Generated randomly if omitted.
            header: Additional authenticated data (AAD).
        """
        if len(key) != 32:
            raise ValueError("AES-256 requires a 32-byte key.")
        self.__key: bytes = key if key is not None else get_random_bytes(32)
        self.__header: bytes = (
            header
            if header is not None
            else b'{"version":1,"cipher":"AES-256-GCM"}'
        )

    @property
    def key(self) -> bytes:
        """Return the AES-256 encryption key."""
        return self.__key

    @property
    def header(self) -> bytes:
        """Return the additional authenticated data (AAD)."""
        return self.__header

    def encrypt(self, plaintext: Buffer) -> tuple[bytes, bytes, bytes]:
        """
        Encrypt plaintext using AES-256-GCM.
        Args:
            plaintext: Data to encrypt.
        Returns:
            A tuple containing: - nonce - ciphertext - authentication tag
        """
        aes = AES.new(self.key, AES.MODE_GCM)
        nonce = aes.nonce
        aes.update(
            self.header
        )
        ciphertext, tag = aes.encrypt_and_digest(plaintext)
        return nonce, ciphertext, tag

    def decrypt(
        self,
        nonce: bytes,
        ciphertext: Buffer,
        tag: bytes,
    ) -> bytes:
        """
        Decrypt and authenticate ciphertext using AES-256-GCM.
        Args:
            nonce: Nonce generated during encryption.
            ciphertext: Encrypted data.
            tag: Authentication tag generated during encryption.
        Returns:
            The decrypted plaintext.
        Raises:
            ValueError:
                If the ciphertext, tag, nonce,
                or authenticated header has been modified.
        """
        aes = AES.new(
            self.key,
            AES.MODE_GCM,
            nonce=nonce,
        )
        aes.update(self.header)

        return aes.decrypt_and_verify(
            ciphertext,
            tag,
        )
