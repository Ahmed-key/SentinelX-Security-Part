# Dataset profiles (snapshot)

`cic_ids2017.yaml` and `unsw_nb15.yaml` are copies of the team repository's dataset profiles
(https://github.com/D-engahmed/ml_project, `configs/datasets/`, snapshot of commit 0d25e0b, 2026-12-05).
The tests read the `labels.families` keys of every profile here and require a mapping entry for each.
When the team changes a profile, copy the new file here; a missing mapping entry then fails the tests.