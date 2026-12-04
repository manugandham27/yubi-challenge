"""Seed VoxGuard database with labeled demo conversations through the real pipeline."""

import json
from pathlib import Path

from voxguard.core.config import get_settings
from voxguard.core.domain import ConversationRecord, DataOrigin
from voxguard.main import build_container


def main() -> None:
    settings = get_settings()
    container = build_container(settings)
    try:
        demo_path = Path("data/synthetic/demo_conversations.json")
        raw_items = json.loads(demo_path.read_text(encoding="utf-8"))
        created_count = 0
        dedup_count = 0

        for item in raw_items:
            item["data_origin"] = DataOrigin.SEEDED_DEMO.value
            conv = ConversationRecord.model_validate(item)
            res = container.ingestion_service.ingest_conversation(conv)
            if res.deduplicated:
                dedup_count += 1
            else:
                created_count += 1

        chain = container.audit_repo.verify_chain()
        print(
            json.dumps(
                {
                    "seeded_new": created_count,
                    "deduplicated": dedup_count,
                    "chain_valid": chain.valid,
                    "total_chain_records": chain.checked_records,
                },
                indent=2,
            )
        )
    finally:
        container.ai_analyzer.shutdown()
        container.db.dispose()


if __name__ == "__main__":
    main()
