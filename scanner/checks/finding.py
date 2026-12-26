"""Finding factory — every finding pairs the attacker scenario with the fix."""


def finding(title, severity, confidence, category, attack_scenario, evidence,
            recommendation, references, impact=""):
    return {
        "title": title, "severity": severity, "confidence": confidence,
        "category": category, "attack_scenario": attack_scenario,
        "impact": impact or attack_scenario.split(".")[0] + ".",
        "evidence": str(evidence)[:600], "recommendation": recommendation,
        "references": references, "confirmed_exploit": False,
    }
