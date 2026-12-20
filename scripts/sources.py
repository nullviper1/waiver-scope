"""Read pinned upstream release artifacts without extracting or deploying manifests."""

import io
import json
import tarfile
from collections import Counter, defaultdict
from collections.abc import Iterator
from pathlib import Path, PurePosixPath
from typing import Any

import httpx
import yaml
from pydantic import ValidationError

from waivers.engine import Population
from waivers.schema import KINDS, Resource, sha

type Buckets = dict[tuple[str, str, str], Population]


def read(row: dict[str, Any], root: Path, fetch: bool) -> bytes:
    path = root / str(row["file"])
    if not path.exists() and fetch:
        project, commit = row["project"], row["commit"]
        url = (
            f"https://codeload.github.com/{project}/tar.gz/{commit}"
            if path.suffix == ".tgz"
            else f"https://raw.githubusercontent.com/{project}/{commit}/manifests/install.yaml"
        )
        response = httpx.get(url, timeout=75)
        response.raise_for_status()
        if sha(response.content) != row["sha256"]:
            raise ValueError(f"Source digest changed for {path.name}")
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_bytes(response.content)
    data = path.read_bytes()
    if len(data) != row["bytes"] or sha(data) != row["sha256"]:
        raise ValueError(path.name)
    return data


def manifests(data: bytes) -> Iterator[bytes]:
    if not data.startswith(bytes.fromhex("1f8b")):
        yield data
        return
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for item in archive:
            path = PurePosixPath(item.name)
            if (
                item.isfile()
                and len(path.parts) == 3
                and path.parent.name == "manifests"
                and path.suffix == ".yaml"
            ):
                member = archive.extractfile(item)
                if member is None:
                    raise ValueError("unreadable manifest")
                with member:
                    yield member.read()


def project(data: bytes, counts: Counter[str]) -> Buckets:
    result: Buckets = defaultdict(dict)
    for manifest in manifests(data):
        for doc in yaml.load_all(manifest, Loader=yaml.CSafeLoader):
            if not doc:
                continue
            counts["documents"] += 1
            if doc["kind"] not in KINDS:
                counts["excluded_kind"] += 1
                continue
            meta = doc["metadata"]
            try:
                item = Resource(
                    namespace=meta.get("namespace", "sample"),
                    apiVersion=doc["apiVersion"],
                    kind=doc["kind"],
                    name=meta["name"],
                    labels=meta.get("labels", {}),
                    owner=None,
                    evidence=None,
                )
            except ValidationError:
                counts["outside_contract"] += 1
                continue
            if item.identity in result[item.bucket]:
                raise ValueError("duplicate in dataset")
            counts["observations"] += 1
            result[item.bucket][item.identity] = item.labels
    if not result:
        raise ValueError("empty release")
    return result


def load(root: Path, fetch: bool, counts: Counter[str]) -> Iterator[tuple[str, str, str, Buckets]]:
    for row in json.loads(Path("fixtures/sources.json").read_bytes())["releases"]:
        yield row["project"], row["tag"], row["split"], project(read(row, root, fetch), counts)
