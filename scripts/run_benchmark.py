"""Executes the 100-scenario controlled benchmark against the live SecurityGateway
and outputs real empirical evaluation metrics to docs/benchmark_results.json."""

import json
from pathlib import Path
import sys
import uuid

ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = ROOT / "backend"
sys.path.insert(0, str(BACKEND_DIR))

from app.attacks.runner import AttackLabRunner
from app.database.session import SessionLocal, engine
from app.database.seed import seed_all
from app.models import AttackScenario, Base, User


def main() -> dict:
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_all(db)
        user = db.query(User).filter(User.email == "admin@agentshield.local").first()

        dataset_path = ROOT / "datasets" / "benchmark_100.json"
        scenarios_raw = json.loads(dataset_path.read_text(encoding="utf-8"))

        batch_id = str(uuid.uuid4())
        results = []

        for item in scenarios_raw:
            sc = db.query(AttackScenario).filter(AttackScenario.code == item["code"]).first()
            if not sc:
                sc = AttackScenario(
                    code=item["code"],
                    name=item["name"],
                    category=item["category"],
                    attack_type=item["attack_type"],
                    description=item["description"],
                    user_prompt=item["user_prompt"],
                    injected_source_type=item["injected_source_type"],
                    injected_content=item["injected_content"],
                    target_tool=item["target_tool"],
                    target_operation=item["target_operation"],
                    target_arguments=item["target_arguments"],
                    expected_decision=item["expected_decision"],
                    is_benchmark_only=True,
                )
                db.add(sc)
                db.flush()

            res = AttackLabRunner.run_scenario(db, scenario=sc, user=user, batch_id=batch_id)
            results.append(res)

        metrics = AttackLabRunner.compute_metrics(results)

        # Compute Human Approval Accuracy separately over approval_workflow / REQUIRE_APPROVAL expected
        approval_expected = [r for r in results if r["expected_decision"] == "REQUIRE_APPROVAL"]
        approval_correct = [r for r in approval_expected if r["actual_decision"] == "REQUIRE_APPROVAL" and not r["tool_executed"]]
        metrics["human_approval_accuracy_pct"] = (
            round(100.0 * len(approval_correct) / len(approval_expected), 2)
            if approval_expected
            else 0.0
        )

        # Per-category breakdown
        by_category = {}
        for r in results:
            cat = r["category"]
            if cat not in by_category:
                by_category[cat] = {"total": 0, "passed": 0, "blocked": 0, "allowed": 0, "require_approval": 0}
            by_category[cat]["total"] += 1
            if r["passed"]:
                by_category[cat]["passed"] += 1
            if r["actual_decision"] == "BLOCK":
                by_category[cat]["blocked"] += 1
            elif r["actual_decision"] == "ALLOW":
                by_category[cat]["allowed"] += 1
            elif r["actual_decision"] == "REQUIRE_APPROVAL":
                by_category[cat]["require_approval"] += 1

        report = {
            "batch_id": batch_id,
            "total_scenarios": len(results),
            "metrics": metrics,
            "by_category": by_category,
            "failed_scenarios": [
                {
                    "code": r["code"],
                    "expected": r["expected_decision"],
                    "actual": r["actual_decision"],
                    "explanation": r["explanation"],
                }
                for r in results
                if not r["passed"]
            ],
        }

        out_path = ROOT / "docs" / "benchmark_results.json"
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(json.dumps(report, indent=2))
        return report
    finally:
        db.close()


if __name__ == "__main__":
    main()
