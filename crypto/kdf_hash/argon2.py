from argon2.low_level import hash_secret_raw, verify_secret, Type
from typing import Literal
import os


class Argon2id:
    """
    Argon2id password-based key derivation function.

    Provides password hashing and verification using the Argon2id
    algorithm with configurable computational parameters.
    """

    def __init__(
        self,
        time_cost: int = 4,
        memory_cost: int = 262144,
        parallelism: int = 4,
        hash_len: int = 32,
        argon_type: Type = Type.ID,
        version: int = 0x13
    ) -> None:
        """
        Initialize an Argon2id instance.

        Args:
            time_cost: Number of iterations performed by Argon2.
            memory_cost: Amount of memory used, in KiB.
            parallelism: Number of parallel computational lanes.
            hash_len: Length of the derived key, in bytes.
            argon_type: Argon2 variant. Defaults to Argon2id.
            version: Argon2 algorithm version.
        """
        self.__salt: bytes = os.urandom(16)
        self.__time_cost: int = time_cost
        self.__memory_cost: int = memory_cost
        self.__parallelism: int = parallelism
        self.__hash_len: int = hash_len
        self.__type: Type = argon_type
        self.__version: int = version

    @property
    def salt(self):
        """Return the salt used by Argon2id."""
        return self.__salt

    @salt.setter
    def salt(self, salt: bytes):
        """Set the salt used by Argon2id."""
        if len(salt) != 32:
            raise ValueError("Salt must be exactly 32 bytes.")
        self.__salt = salt

    def derive(
            self,
            password: bytes
    ) -> tuple[bytes, bytes]:
        """
        Derive a cryptographic key from a password.

        Args:
            password: Password encoded as bytes.

        Returns:
            The derived cryptographic key.
        """
        return hash_secret_raw(
            password,
            self.__salt,
            self.__time_cost,
            self.__memory_cost,
            self.__parallelism,
            self.__hash_len,
            self.__type,
            self.__version
        ), self.__salt

    def verify(
            self,
            password: bytes,
            hash_value: bytes
    ) -> Literal[True]:
        """
        Verify a password against a previously derived hash.

        Args:
            hash_value: Previously generated Argon2 hash.
            password: Password to verify, encoded as bytes.

        Returns:
            True if the password matches.

        Raises:
            VerifyMismatchError: If the password does not match.
        """
        return verify_secret(
            hash_value,
            password,
            self.__type
        )
