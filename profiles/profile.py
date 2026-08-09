from dataclasses import dataclass
import json
import uuid
import base64


@dataclass
class InfoEncryptionFile:
    """
    Metadata required to decrypt an encrypted profile file.

    The values are stored as bytes in Python, then encoded to base64
    when the profile is serialized to JSON.
    """
    header: bytes
    nonce: bytes
    tag: bytes

    def to_dict(self) -> dict:
        """
        Convert encryption metadata to a JSON-compatible dictionary.

        JSON cannot store bytes directly, so each value is encoded
        as a base64 string.
        """
        return {
            "header": base64.b64encode(self.header).decode(),
            "nonce": base64.b64encode(self.nonce).decode(),
            "tag": base64.b64encode(self.tag).decode()
        }
    
    @classmethod
    def from_dict(cls, data: dict) -> "InfoEncryptionFile":
        """
        Rebuild encryption metadata from a dictionary.

        Base64 strings are decoded back to bytes.
        """
        return cls(
            header=base64.b64decode(data["header"]),
            nonce=base64.b64decode(data["nonce"]),
            tag=base64.b64decode(data["tag"])
        )



@dataclass
class Infocc:
    """
    Command channel information used to communicate with the C2 server.
    """
    password: bytes
    public_key: bytes

    def to_dict(self) -> dict:
        """
        Convert C2 command channel secrets to a JSON-compatible dictionary.
        """
        return {
            "password":  base64.b64encode(self.password).decode(),
            "public_key": base64.b64encode(self.public_key).decode()
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Infocc":
        """
        Rebuild C2 command channel information from a dictionary.
        """
        return cls(
            password=base64.b64decode(data["password"]),
            public_key=base64.b64decode(data["public_key"])
        )
    
@dataclass
class Utilisateur:
    """
    Local user identity stored inside a profile.

    The public/private keys are kept as bytes in memory and encoded
    before being written to JSON.
    """
    pseudo: str
    public_key: bytes 
    private_key: bytes
    info_encryption_file: InfoEncryptionFile

    def to_dict(self) -> dict:
        """
        Convert the user identity to a JSON-compatible dictionary.
        """
        return {
            "pseudo": self.pseudo,
            "public_key": base64.b64encode(self.public_key).decode(),
            "private_key": base64.b64encode(self.private_key).decode(),
            "info_encryption_file": self.info_encryption_file.to_dict()
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Utilisateur":
        """
        Rebuild a user identity from a dictionary.

        Nested encryption metadata is rebuilt through its own from_dict method.
        """
        return cls(
            pseudo=data["pseudo"],
            public_key=base64.b64decode(data["public_key"]),
            private_key=base64.b64decode(data["private_key"]),
            info_encryption_file=InfoEncryptionFile.from_dict(data["info_encryption_file"])
        )

@dataclass
class Serveurc2:
    """
    Network configuration for the C2 server linked to the profile.
    """
    ip: str
    port: int
    domaine: str
    dns: str
    info_cc: Infocc 

    def to_dict(self) -> dict:
        """
        Convert the C2 server configuration to a JSON-compatible dictionary.
        """
        return {
            "ip": self.ip,
            "port": self.port,
            "domaine": self.domaine,
            "dns": self.dns,
            "info_cc": self.info_cc.to_dict()
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Serveurc2":
        """
        Rebuild a C2 server configuration from a dictionary.
        """
        return cls(
            ip=data["ip"],
            port=data["port"],
            domaine=data["domaine"],
            dns=data["dns"],
            info_cc=Infocc.from_dict(data["info_cc"])
        )

@dataclass
class Contact:
    """
    Remote contact known by the local profile.
    """
    pseudo: str
    public_key: bytes
    password: bytes

    def to_dict(self) -> dict:
        """
        Convert a contact to a JSON-compatible dictionary.
        """
        return {
            "pseudo": self.pseudo,
            "public_key": base64.b64encode(self.public_key).decode(),
            "password": base64.b64encode(self.password).decode()
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Contact":
        """
        Rebuild a contact from a dictionary.
        """
        return cls(
            pseudo=data["pseudo"],
            public_key=base64.b64decode(data["public_key"]),
            password=base64.b64decode(data["password"])
        )

    
@dataclass
class Relay:
    """
    Messaging relay used to pass messages between clients.
    """
    ip: str
    port: int
    public_key: bytes

    def to_dict(self) -> dict:
        """
        Convert relay configuration to a JSON-compatible dictionary.
        """
        return {
            "ip": self.ip,
            "port": self.port,
            "public_key": base64.b64encode(self.public_key).decode()
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Relay":
        """
        Rebuild relay configuration from a dictionary.
        """
        return cls(
            ip=data["ip"],
            port=data["port"],
            public_key=base64.b64decode(data["public_key"])
        )

@dataclass
class Profile:
    """
    Main profile container.

    A profile links the local user, C2 configuration, relay configuration,
    and known contacts under a single UUID.
    """
    id: uuid.UUID
    utilisateur: Utilisateur
    serveur_c2: Serveurc2
    relay: Relay
    contacts: list[Contact]

    def to_dict(self) -> dict:
        """
        Convert the whole profile to a JSON-compatible dictionary.

        Nested objects are converted through their own to_dict methods.
        """
        return {
            "id": str(self.id),
            "utilisateur": self.utilisateur.to_dict(),
            "serveur_c2": self.serveur_c2.to_dict(),
            "relay": self.relay.to_dict(),
            "contacts": [contact.to_dict() for contact in self.contacts]
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Profile":
        """
        Rebuild a complete profile from a dictionary.

        Nested dictionaries are rebuilt into their matching dataclass objects.
        """
        return cls(
            id=uuid.UUID(data["id"]),
            utilisateur=Utilisateur.from_dict(data["utilisateur"]),
            serveur_c2=Serveurc2.from_dict(data["serveur_c2"]),
            relay=Relay.from_dict(data["relay"]),
            contacts=[Contact.from_dict(contact) for contact in data["contacts"]]
        )

    def to_json(self) -> str:
        """
        Serialize the profile to a formatted JSON string.
        """
        return json.dumps(self.to_dict(), indent=4)

    @classmethod
    def from_json(cls, json_str: str) -> "Profile":
        """
        Rebuild a profile from a JSON string.
        """
        data = json.loads(json_str)
        return cls.from_dict(data)

    
