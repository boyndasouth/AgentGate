"""Sandbox approvals must not reach the chat channel. No database or Slack needed.

    docker compose run --rm --no-deps -T -v "${PWD}/broker/tests:/srv/tests" broker python /srv/tests/test_quiet_tools.py
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app.approvals import ApprovalService  # noqa: E402


class Notifier:
    def __init__(self) -> None:
        self.posted: list[str] = []

    async def post(self, row: dict):
        self.posted.append(row["tool"])
        return "C1", "1.0"


class Conn:
    async def execute(self, *args) -> None:
        pass


async def main() -> int:
    notifier = Notifier()
    service = ApprovalService(None, None, ttl_seconds=120, notifier=notifier)
    results = {t: await service.announce(Conn(), {"id": "a", "tool": t}, 1)
               for t in ("sbx.crm.refund", "sbx.repo.delete_branch", "transfer_funds", "send_email", "my.sbx.tool")}
    checks = [
        ("sandbox tools are not announced", not results["sbx.crm.refund"] and not results["sbx.repo.delete_branch"]),
        ("real tools are announced", results["transfer_funds"] and results["send_email"]),
        ("only a leading sbx. is quiet", results["my.sbx.tool"]),
        ("the notifier saw exactly the real ones", notifier.posted == ["transfer_funds", "send_email", "my.sbx.tool"]),
    ]
    for name, ok in checks:
        print(f"{'PASS' if ok else 'FAIL'}  {name}")
    return 0 if all(ok for _, ok in checks) else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
