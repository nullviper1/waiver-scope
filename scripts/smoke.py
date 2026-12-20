"""Exercise the running service in a dedicated disposable Compose project."""

import os
import secrets
import subprocess  # nosec B404
import tempfile
from pathlib import Path
from typing import Any

from waivers.service import Identity, client, generate


def compose(*args: str) -> str:
    command = ["docker", "compose", *args]
    raw = subprocess.check_output(command, timeout=150, text=True)  # nosec B603
    return raw.strip()


def check(ok: bool) -> None:
    if not ok:
        raise RuntimeError("service decision mismatch")


def main() -> None:
    if not os.environ.get("COMPOSE_PROJECT_NAME", "").startswith("waivers-check-"):
        raise SystemExit("Choose a disposable waivers-check- project")

    def operator(op: str, *args: str) -> str:
        return compose("exec", "-T", "api", "waiver-scope", op, "/state/app.db", *args)

    generation = operator("info")
    tenant = "test-" + secrets.token_hex(4)
    port = int(os.environ.get("APP_PORT", "8791"))
    with tempfile.TemporaryDirectory() as tmp:

        def enroll(role: str) -> None:
            operator("enroll", tenant, role, role, "support", generate(Path(tmp) / role))

        def call(actor: str, op: str, /, **kw: Any) -> dict[str, Any]:
            return client(
                port, Identity(tenant=tenant, actor=actor), Path(tmp) / actor, generation, op, kw
            )

        import time

        from waivers.commands import sample
        from waivers.receipts import verify

        for role in ("admin", "requester", "reviewer", "operator", "reader", "collector"):
            enroll(role)
        pin = operator("pin")
        example = sample(int(time.time()), "support")
        ref = call("collector", "register", **example)["reference"]
        prop = call("requester", "propose", reference=ref)["reference"]
        check(call("reviewer", "approve", proposal=prop)["decision"] == "approved")
        compose("up", "-d", "--force-recreate", "--no-build", "--wait", "--wait-timeout", "100")
        first = call("operator", "release", proposal=prop, reference=ref, previous=None)
        head = first["reference"]
        check(verify(first["receipt"], pin) == head)
        check(call("operator", "confirm", reference=head)["decision"] == "ok")
        import sys

        gate = [
            sys.executable,
            "-m",
            "waivers.cli",
            "gate",
            "--port",
            str(port),
            "--",
            tenant,
            "support",
            "operator",
            generation,
            pin,
            head,
            example["build"],
            ref,
            str(Path(tmp) / "operator"),
        ]
        outcome = subprocess.run(gate, timeout=30, capture_output=True, check=False)  # nosec B603
        if outcome.returncode:
            raise RuntimeError(
                f"gate exited {outcome.returncode}: {outcome.stderr.decode(errors='replace')[:350]}"
            )
        gate[13] = "f" * 64
        outcome = subprocess.run(gate, timeout=30, capture_output=True, check=False)  # nosec B603
        check(outcome.returncode == 2)
        example["resources"][0]["name"] = "settlement"
        example["version"] = 2
        ref = call("collector", "register", **example)["reference"]
        check(
            call("operator", "release", proposal=prop, reference=ref, previous=head)["rules"]
            == ["R1"]
        )
        example["resources"][0]["name"] = "ledger"
        example["version"] = 3
        example["build"] = "d" * 64
        ref = call("collector", "register", **example)["reference"]
        second = call("operator", "release", proposal=prop, reference=ref, previous=head)
        check(second["decision"] == "released")
        example["build"] = "b" * 64
        example["version"] = 4
        ref = call("collector", "register", **example)["reference"]
        third = call(
            "operator", "rollback", proposal=prop, reference=ref, previous=second["reference"]
        )
        check(third["decision"] == "rolled_back")
        backup = "/state/" + tenant + ".backup"
        restored = "/state/" + tenant + ".recovered"
        operator("backup", backup)
        check(
            compose("exec", "-T", "api", "waiver-scope", "restore", restored, backup) != generation
        )
        check(compose("exec", "-T", "api", "waiver-scope", "pin", restored) != pin)
        check(call("admin", "revoke", actor="reviewer")["decision"] == "revoked")
        check(call("operator", "confirm", reference=third["reference"])["decision"] == "block")
        check(call("admin", "withdraw", proposal=prop)["decision"] == "withdrawn")
        print(
            "Verified register, independent approval, restart, signature, blocked change, release, rollback, restore, revocation and withdrawal."
        )
        check(bool(call("admin", "audit")["events"]))


if __name__ == "__main__":
    main()
