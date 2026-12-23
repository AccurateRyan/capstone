"""Offline Q-learning for allocating a simulated analyst review budget."""

import json
import math
import random
from pathlib import Path


STAGES = ("discovery", "transfer", "elevation", "pivot", "decoy_reference", "other")
ACTIONS = ("record", "review", "priority_review")
BUDGET = 4
STATES = [(stage, budget) for stage in STAGES for budget in range(BUDGET + 1)]


def zero_table():
    return {state: [0.0] * len(ACTIONS) for state in STATES}


def choose(table, stage, budget):
    return max(range(min(budget, 2) + 1), key=table[stage, budget].__getitem__)


def read_policy(path, corpus=None):
    with Path(path).open(encoding="utf-8") as stream:
        model = json.load(stream)
    if model["schema"] != 1 or model["actions"] != list(ACTIONS):
        raise ValueError("Policy schema or action vocabulary mismatch")
    if corpus is not None and model.get("corpus") != corpus:
        raise ValueError("The replay corpus differs from the policy's frozen training snapshot")
    table = {}
    for stage, budget in STATES:
        values = model["q"][f"{stage}:{budget}"]
        if len(values) != len(ACTIONS) or any(not math.isfinite(value) for value in values):
            raise ValueError(f"Invalid Q-values for {stage}:{budget}")
        table[stage, budget] = values
    return table


def annotate(rng, stages):
    chance = {"discovery": 0.06, "other": 0.03, "transfer": 0.55,
              "elevation": 0.68, "pivot": 0.8, "decoy_reference": 0.92}
    return [(stage, rng.random() < chance[stage], rng.random()) for stage in stages]


def scenario(rng, holdout):
    """Generate labeled scenarios with a different stage mix for evaluation."""
    if holdout:
        patterns = [
            ("other", "discovery", "transfer", "decoy_reference"),
            ("discovery", "elevation", "pivot", "transfer"),
            ("other", "discovery", "other"),
            ("discovery", "transfer", "other", "pivot"),
        ]
    else:
        patterns = [
            ("discovery", "other", "decoy_reference"),
            ("discovery", "transfer", "elevation", "decoy_reference"),
            ("other", "pivot", "transfer", "decoy_reference"),
            ("discovery", "other"),
            ("transfer", "other", "elevation"),
        ]
    return annotate(rng, rng.choice(patterns))


def outcome(action, actionable, draw):
    surfaced = actionable and draw < (0.0, 0.60, 0.95)[action]
    return 5 * surfaced - (0.0, 0.45, 1.25)[action], surfaced


def train(episodes, seed, path, replay=(), corpus=None):
    rng = random.Random(seed)
    table = zero_table()
    for episode in range(episodes):
        events = (annotate(rng, rng.choice(replay)) if replay and episode % 2 == 0
                  else scenario(rng, holdout=False))
        budget = BUDGET
        epsilon = max(0.05, 0.30 * (1 - episode / episodes))
        for index, (stage, actionable, draw) in enumerate(events):
            available = range(min(budget, 2) + 1)
            action = rng.choice(available) if rng.random() < epsilon else choose(table, stage, budget)
            reward, _ = outcome(action, actionable, draw)
            remaining = budget - action
            future = 0.0
            if index + 1 < len(events):
                next_stage = events[index + 1][0]
                future = table[next_stage, remaining][choose(table, next_stage, remaining)]
            old = table[stage, budget][action]
            table[stage, budget][action] = old + 0.08 * (reward + 0.95 * future - old)
            budget = remaining
    model = {
        "schema": 1,
        "source": "Cowrie stage replay and synthetic simulator" if replay else "synthetic scenario simulator",
        "corpus": corpus,
        "actions": ACTIONS,
        "episodes": episodes,
        "seed": seed,
        "q": {f"{stage}:{budget}": values for (stage, budget), values in table.items()},
    }
    with Path(path).open("x", encoding="utf-8") as stream:
        json.dump(model, stream, indent=2)
        stream.write("\n")


def evaluate(table, episodes, seed, replay=None):
    rng = random.Random(seed)
    events = ([scenario(rng, holdout=True) for _ in range(episodes)] if replay is None
              else [annotate(rng, stages) for stages in replay[:episodes]])
    episodes = len(events)
    cold = zero_table()
    policies = {
        "cold_untrained": lambda stage, budget: choose(cold, stage, budget),
        "fixed_rules": lambda stage, budget: min(budget, {
            "transfer": 1, "elevation": 1, "pivot": 2, "decoy_reference": 2,
        }.get(stage, 0)),
        "offline_trained": lambda stage, budget: choose(table, stage, budget),
    }
    result = {}
    total_actionable = sum(actionable for episode in events for _, actionable, _ in episode)
    for name, pick in policies.items():
        rewards = spent = captures = 0
        for episode in events:
            budget = BUDGET
            for stage, actionable, draw in episode:
                action = pick(stage, budget)
                reward, surfaced = outcome(action, actionable, draw)
                rewards += reward
                captures += surfaced
                spent += action
                budget -= action
        result[name] = {
            "mean_return": round(rewards / episodes, 4),
            "mean_review_units": round(spent / episodes, 4),
            "actionable_surfaced": captures,
            "actionable_total": total_actionable,
        }
    split = "synthetic holdout" if replay is None else "chronological Cowrie holdout with simulated rewards"
    return {"episodes": episodes, "seed": seed, "scenario_split": split,
            "policies": result}
