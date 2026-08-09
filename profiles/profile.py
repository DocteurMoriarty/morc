from dataclasses import dataclass, asdict
import json
import uuid
import base64


@dataclass
class InfoEncryptionFile:
    header: bytes
    nonce: bytes
    tag: bytes

    def to_dict(self):
        return {
            "header": base64.b64encode(self.header).decode(),
            "nonce": base64.b64encode(self.nonce).decode(),
            "tag": base64.b64encode(self.tag).decode()
        }
    @classmethod
    def from_dict(cls, data:dict):
        return cls(
            header=base64.b64decode(data["header"]),
            nonce=base64.b64decode(data["nonce"]),
            tag=base64.b64decode(data["tag"])
        )


@dataclass
class Infocc:
    password: bytes
    public_key: bytes

    def to_dict(self):
        return {
            "password":  base64.b64encode(self.password).decode(),
            "public_key": base64.b64encode(self.public_key).decode()
        }

    @classmethod
    def from_dict(cls, data:dict):
        return cls(
            password=base64.b64decode(data["password"]),
            public_key=base64.b64decode(data["public_key"])
        )
    
@dataclass
class Utilisateur:
    pseudo: str
    public_key: bytes 
    private_key: bytes
    info_encryption_file: InfoEncryptionFile

    def to_dict(self):
        return{
            "pseudo": self.pseudo,
            "public_key": base64.b64encode(self.public_key).decode(),
            "private_key": base64.b64encode(self.private_key).decode(),
            "info_encryption_file": self.info_encryption_file.to_dict()
        }
    @classmethod
    def from_dict(cls, data:dict):
        return cls(
            pseudo=data["pseudo"],
            public_key=base64.b64decode(data["public_key"]),
            private_key=base64.b64decode(data["private_key"]),
            info_encryption_file=InfoEncryptionFile.from_dict(data["info_encryption_file"])
        )

@dataclass
class Serveurc2:
    ip: str
    port: int
    domaine: str
    dns: str
    info_cc: Infocc 

    def to_dict(self):
        return {
            "ip": self.ip,
            "port": self.port,
            "domaine": self.domaine,
            "dns": self.dns,
            "info_cc": self.info_cc.to_dict()
        }

    @classmethod
    def from_dict(cls, data:dict):
        return cls(
            ip=data["ip"],
            port=data["port"],
            domaine=data["domaine"],
            dns=data["dns"],
            info_cc=Infocc.from_dict(data["info_cc"])

            )

@dataclass
class Contact:
    pseudo: str
    public_key: bytes
    password: bytes

    def to_dict(self):
        return {
            "pseudo": self.pseudo,
            "public_key": base64.b64encode(self.public_key).decode(),
            "password": base64.b64encode(self.password).decode()
        }

    @classmethod
    def from_dict(cls, data:dict):
        return cls(
            pseudo=(data["pseudo"]),
            public_key=base64.b64decode(data["public_key"]),
            password=base64.b64decode(data["password"])
        )

    
@dataclass
class Relay:
    ip:str
    port:int
    public_key:bytes

    def to_dict(self):
        return {
            "ip": self.ip,
            "port": self.port,
            "public_key": base64.b64encode(self.public_key).decode()
        }

    @classmethod
    def from_dict(cls, data:dict):
        return cls(
            ip=data["ip"],
            port=data["port"],
            public_key=base64.b64decode(data["public_key"])
        )

@dataclass
class Profile:
    id:uuid.UUID
    utilisateur: Utilisateur
    serveur_c2: Serveurc2
    relay: Relay
    contacts: list[Contact]

    def to_dict(self):
        return {
            "id": str(self.id),
            "utilisateur": self.utilisateur.to_dict(),
            "serveur_c2": self.serveur_c2.to_dict(),
            "relay": self.relay.to_dict(),
            "contacts": [contact.to_dict() for contact in self.contacts]
        }

    @classmethod
    def from_dict(cls, data:dict):
        return cls(
            id=uuid.UUID(data["id"]),
            utilisateur=Utilisateur.from_dict(data["utilisateur"]),
            serveur_c2=Serveurc2.from_dict(data["serveur_c2"]),
            relay=Relay.from_dict(data["relay"]),
            contacts=[Contact.from_dict(contact) for contact in data["contacts"]]
        )

    def to_json(self):
        return json.dumps(self.to_dict(), indent=4)

    @classmethod
    def from_json(cls, json_str: str):
        data= json.loads(json_str)
        return cls.from_dict(data)

    