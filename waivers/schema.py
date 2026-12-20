"""Versioned, metadata-only contracts for an exception review."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Annotated, Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

ID = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$")]
Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
Timestamp = Annotated[int, Field(gt=0, le=253402300799)]
Namespace = Annotated[str, Field(pattern=r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")]
TOKEN = re.compile(r"[a-zA-Z0-9](?:[-a-zA-Z0-9_.]{0,61}[a-zA-Z0-9])?")
DNS = re.compile(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?")
KINDS = frozenset(
    "ConfigMap ServiceAccount Service Role RoleBinding Deployment StatefulSet DaemonSet Job CronJob Pod NetworkPolicy Ingress HorizontalPodAutoscaler PodDisruptionBudget ServiceMonitor PodMonitor PrometheusRule Alertmanager Prometheus Probe ThanosRuler".split()
)
DAY = 86400


def canonical(data: object) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def unique(items: list[tuple[str, Any]]) -> dict[str, Any]:
    if len(dict(items)) != len(items):
        raise ValueError("duplicate JSON field")
    return dict(items)


def valid_dns(name: str) -> bool:
    return len(name) <= 253 and all(DNS.fullmatch(part) for part in name.split("."))


def validate_labels(key: str, values: list[str]) -> None:
    prefix, _, name = key.rpartition("/")
    if not TOKEN.fullmatch(name) or ("/" in key and not valid_dns(prefix)):
        raise ValueError("invalid Kubernetes label key")
    if any(v and not TOKEN.fullmatch(v) for v in values):
        raise ValueError("invalid Kubernetes label value")


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    def fingerprint(self) -> str:
        return sha(canonical(self.model_dump()))


class Expression(Model):
    key: str
    operator: Literal["In", "NotIn", "Exists", "DoesNotExist"]
    values: list[str] = Field(default_factory=list, max_length=32)

    @model_validator(mode="after")
    def check(self) -> Self:
        validate_labels(self.key, self.values)
        if (self.operator in {"In", "NotIn"}) != bool(self.values):
            raise ValueError("invalid selector operand count")
        return self

    def matches(self, labels: dict[str, str]) -> bool:
        if self.operator == "Exists":
            return self.key in labels
        if self.operator == "DoesNotExist":
            return self.key not in labels
        value = labels.get(self.key)
        return value in self.values if self.operator == "In" else value not in self.values


class Selector(Model):
    matchLabels: dict[str, str] = Field(default_factory=dict, max_length=32)
    matchExpressions: list[Expression] = Field(default_factory=list, max_length=32)

    @model_validator(mode="after")
    def check(self) -> Self:
        if not (self.matchLabels or self.matchExpressions):
            raise ValueError("unbounded selector refused")
        for k, v in self.matchLabels.items():
            validate_labels(k, [v])
        return self

    def matches(self, labels: dict[str, str]) -> bool:
        return all(labels.get(key) == value for key, value in self.matchLabels.items()) and all(
            x.matches(labels) for x in self.matchExpressions
        )


class Boundary(Model):
    namespace: Namespace
    apiVersion: str = Field(max_length=275)
    kind: ID

    @model_validator(mode="after")
    def check_kind(self) -> Self:
        if self.kind not in KINDS or not re.fullmatch(
            r"(?:[a-z0-9.-]+/)?v[0-9]+(?:(?:alpha|beta)[0-9]+)?", self.apiVersion
        ):
            raise ValueError("unsupported scope")
        return self

    @property
    def bucket(self) -> tuple[str, str, str]:
        return self.namespace, self.apiVersion, self.kind


class Resource(Boundary):
    name: str
    labels: dict[str, str] = Field(max_length=128)
    owner: ID | None
    evidence: Digest | None

    @model_validator(mode="after")
    def check_metadata(self) -> Self:
        if not valid_dns(self.name):
            raise ValueError("canonical DNS resource name required")
        for k, v in self.labels.items():
            validate_labels(k, [v])
        return self

    @property
    def identity(self) -> str:
        return "|".join([*self.bucket, self.name])


class Ticket(Boundary):
    ticket: ID
    control: ID
    policy: Digest
    owner: ID
    selector: Selector
    issued: Timestamp
    expires: Timestamp
    justification: Digest
    max_members: int = Field(ge=1, le=5000)

    @model_validator(mode="after")
    def check_lifetime(self) -> Self:
        if not self.issued < self.expires <= self.issued + 90 * DAY:
            raise ValueError("invalid exception lifetime")
        return self


class Snapshot(Model):
    schema_version: Literal["1"]
    cluster: ID
    build: Digest
    version: int = Field(ge=1, le=2**31 - 1)
    captured: Timestamp
    complete: bool
    resources: list[Resource] = Field(max_length=5000)
    tickets: list[Ticket] = Field(max_length=100)
    policies: dict[ID, Digest] = Field(max_length=100)

    @model_validator(mode="after")
    def unambiguous(self) -> Self:
        if len({item.identity for item in self.resources}) != len(self.resources):
            raise ValueError("duplicate resource identity")
        if len({item.ticket for item in self.tickets}) != len(self.tickets):
            raise ValueError("duplicate exception")
        return self
