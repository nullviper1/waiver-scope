"""Validate decision evidence offline. A receipt conveys no access rights."""

from typing import Any, Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .schema import ID, Digest, Model, Timestamp, canonical, sha


class Record(Model):
    schema_version: Literal["1"]
    tenant: ID
    cluster: ID
    generation: str
    action: Literal["release", "rollback"]
    proposal: Digest
    operator: ID
    reviewer: ID
    requester: ID
    collector: ID
    previous: Digest | None
    build: Digest
    inventory: Digest
    report: Digest
    issued: Timestamp
    until: Timestamp


class Receipt(Model):
    body: Record
    signature: str


PREFIX = b"waiver-scope/v1/evidence/"


def sign(body: Record, key: Ed25519PrivateKey) -> dict[str, Any]:
    return Receipt(
        body=body, signature=key.sign(PREFIX + canonical(body.model_dump())).hex()
    ).model_dump()


def verify(data: dict[str, Any], pin: str) -> str:
    receipt = Receipt.model_validate(data)
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pin)).verify(
            bytes.fromhex(receipt.signature), PREFIX + canonical(receipt.body.model_dump())
        )
    except InvalidSignature as error:
        raise ValueError("receipt signature mismatch") from error
    return sha(canonical(data))


def validate_gate(
    response: dict[str, Any],
    pin: str,
    reference: str,
    now: int,
    *,
    tenant: str,
    cluster: str,
    operator: str,
    generation: str,
    build: str,
    inventory: str,
) -> None:
    if response.get("decision") != "ok" or response.get("reference") != reference:
        raise ValueError("release not confirmed")
    receipt = response["receipt"]
    if verify(receipt, pin) != reference:
        raise ValueError("receipt changed")
    body = receipt["body"]
    expected = dict(
        tenant=tenant,
        cluster=cluster,
        operator=operator,
        generation=generation,
        build=build,
        inventory=inventory,
    )
    if any(body[k] != v for k, v in expected.items()) or not body["issued"] <= now < body["until"]:
        raise ValueError("wrong release context or expired receipt")
