import math
from typing import Any

def rule_of_three_upper_bound(n: int) -> float:
    """
    Rule of Three (Hanley-Lipman 95% upper bound for zero events):
    If 0 events are observed in n independent trials,
    the 95% confidence upper bound for the true event rate is ~ 3 / n.
    """
    if n <= 0:
        return 1.0
    return round(min(1.0, 3.0 / n), 4)

def wilson_score_interval(successes: int, total: int, z: float = 1.96) -> tuple[float, float]:
    """
    Calculate Wilson Score Interval for binomial proportion (default 95% confidence, z=1.96).
    Far superior to normal approximation, especially near 0 or 1.
    """
    if total <= 0:
        return (0.0, 1.0)
    p_hat = successes / total
    denom = 1.0 + (z ** 2) / total
    center = (p_hat + (z ** 2) / (2.0 * total)) / denom
    margin = (z / denom) * math.sqrt((p_hat * (1.0 - p_hat) / total) + (z ** 2) / (4.0 * (total ** 2)))
    low = max(0.0, center - margin)
    high = min(1.0, center + margin)
    return (round(low, 4), round(high, 4))

def kendall_tau(ranks_a: list[float], ranks_b: list[float]) -> float:
    """
    Compute Kendall's Tau-b rank correlation coefficient between two score rankings.
    Correctly accounts for ties.
    """
    n = len(ranks_a)
    if n <= 1:
        return 1.0

    concordant = 0
    discordant = 0
    ties_a = 0
    ties_b = 0

    for i in range(n):
        for j in range(i + 1, n):
            da = ranks_a[i] - ranks_a[j]
            db = ranks_b[i] - ranks_b[j]

            if da == 0 and db == 0:
                continue
            elif da == 0:
                ties_a += 1
            elif db == 0:
                ties_b += 1
            elif (da > 0 and db > 0) or (da < 0 and db < 0):
                concordant += 1
            else:
                discordant += 1

    denom = math.sqrt((concordant + discordant + ties_a) * (concordant + discordant + ties_b))
    if denom == 0:
        return 1.0
    tau = (concordant - discordant) / denom
    return round(max(-1.0, min(1.0, tau)), 4)

def brier_score(probabilities: list[float], outcomes: list[int]) -> float:
    """
    Compute Brier Score: mean squared error of probability forecasts against binary outcomes.
    Lower score = better calibrated predictions (0.0 is perfect).
    """
    if not probabilities or len(probabilities) != len(outcomes):
        return 1.0
    n = len(probabilities)
    sq_err = sum((p - y) ** 2 for p, y in zip(probabilities, outcomes))
    return round(sq_err / n, 4)
