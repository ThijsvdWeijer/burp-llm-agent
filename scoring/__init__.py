"""Scoring: compares run logs (logs/) against task ground truth (tasks/tasks.yaml).

Lives outside src/ on purpose. The ground-truth isolation invariant (only src/tasks.py may read
ground_truth) says nothing may judge a run's correctness from inside the harness itself; scoring
is exactly that judgement, so it is deliberately a separate, after-the-fact tool, not part of the
agent loop. It reads ground_truth from the task file directly (src.tasks.load_tasks), never from a
run log - a log's own embedded "task" field (written by main.py) is not read here.

Run with score.py: `python score.py prepare` then, after filling in scoring/review.csv by hand,
`python score.py finalize`. See README.md's Scoring section.
"""
