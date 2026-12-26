# /// script
# requires-python = ">=3.10"
# dependencies = ["ortools"]
# ///
# Instance: FG-736FBAC5C6
from ortools.sat.python import cp_model
import json

machines = ["M1", "M2", "M3", "M4", "M5", "M6"]
jobs = ["J1", "J2", "J3", "J4", "J5", "J6", "J7", "J8", "J9", "J10", "J11", "J12", "J13", "J14", "J15", "J16", "J17", "J18"]

cost = {
    "J1": {"M1": 13, "M2": 2, "M3": 10, "M4": 13, "M5": 11, "M6": 11},
    "J2": {"M1": 12, "M2": 7, "M3": 11, "M4": 1, "M5": 9, "M6": 12},
    "J3": {"M1": 13, "M2": 2, "M3": 10, "M4": 11, "M5": 13, "M6": 13},
    "J4": {"M1": 10, "M2": 11, "M3": 10, "M4": 13, "M5": 12, "M6": 3},
    "J5": {"M1": 9, "M2": 9, "M3": 9, "M4": 7, "M5": 7, "M6": 2},
    "J6": {"M1": 8, "M2": 11, "M3": 9, "M4": 2, "M5": 9, "M6": 8},
    "J7": {"M1": 2, "M2": 10, "M3": 9, "M4": 13, "M5": 13, "M6": 7},
    "J8": {"M1": 3, "M2": 10, "M3": 9, "M4": 9, "M5": 13, "M6": 13},
    "J9": {"M1": 1, "M2": 7, "M3": 11, "M4": 13, "M5": 9, "M6": 7},
    "J10": {"M1": 8, "M2": 12, "M3": 1, "M4": 12, "M5": 2, "M6": 11},
    "J11": {"M1": 12, "M2": 8, "M3": 8, "M4": 7, "M5": 10, "M6": 1},
    "J12": {"M1": 8, "M2": 10, "M3": 13, "M4": 1, "M5": 8, "M6": 7},
    "J13": {"M1": 11, "M2": 11, "M3": 1, "M4": 9, "M5": 8, "M6": 13},
    "J14": {"M1": 10, "M2": 11, "M3": 7, "M4": 12, "M5": 1, "M6": 12},
    "J15": {"M1": 9, "M2": 13, "M3": 1, "M4": 12, "M5": 10, "M6": 11},
    "J16": {"M1": 9, "M2": 10, "M3": 1, "M4": 7, "M5": 7, "M6": 12},
    "J17": {"M1": 7, "M2": 8, "M3": 1, "M4": 13, "M5": 13, "M6": 12},
    "J18": {"M1": 7, "M2": 3, "M3": 9, "M4": 8, "M5": 13, "M6": 9},
}

# Reconciled eligibility (Section B + Section G waiving Section F so J13 includes M3)
eligibility = {
    "J1": ["M2", "M6"],
    "J2": ["M1", "M3", "M4"],
    "J3": ["M1", "M2", "M5"],
    "J4": ["M4", "M6"],
    "J5": ["M1", "M5", "M6"],
    "J6": ["M3", "M4"],
    "J7": ["M1", "M2", "M3", "M4"],
    "J8": ["M1", "M2"],
    "J9": ["M1", "M2", "M3", "M4"],
    "J10": ["M1", "M3", "M5", "M6"],
    "J11": ["M2", "M4", "M5", "M6"],
    "J12": ["M1", "M2", "M4", "M6"],
    "J13": ["M1", "M2", "M3", "M4"],
    "J14": ["M1", "M2", "M5"],
    "J15": ["M2", "M3", "M4", "M6"],
    "J16": ["M3", "M4"],
    "J17": ["M3", "M4", "M6"],
    "J18": ["M1", "M2", "M4", "M5"],
}

conflicts = [("J13", "J8"), ("J15", "J18"), ("J2", "J3"), ("J16", "J18"), ("J12", "J13")]
precedence = [("J3", "J16"), ("J7", "J17"), ("J14", "J4"), ("J18", "J5")]

model = cp_model.CpModel()
x = {(j, m): model.NewBoolVar(f"x_{j}_{m}") for j in jobs for m in machines}
tier = {j: model.NewIntVar(1, 6, f"tier_{j}") for j in jobs}

for j in jobs:
    model.Add(sum(x[j, m] for m in machines) == 1)
    for m in machines:
        if m not in eligibility[j]:
            model.Add(x[j, m] == 0)
    model.Add(tier[j] == sum((idx + 1) * x[j, m] for idx, m in enumerate(machines)))

for m in machines:
    model.Add(sum(x[j, m] for j in jobs) <= 4)

model.Add(sum(x[j, "M1"] for j in jobs) == 3)

for j1, j2 in conflicts:
    for m in machines:
        model.Add(x[j1, m] + x[j2, m] <= 1)

for j1, j2 in precedence:
    model.Add(tier[j1] < tier[j2])

model.Minimize(sum(cost[j][m] * x[j, m] for j in jobs for m in machines))

solver = cp_model.CpSolver()
status = solver.Solve(model)
assignment = {j: next(m for m in machines if solver.Value(x[j, m]) == 1) for j in jobs}
print(json.dumps({"assignment": assignment, "objective": int(solver.ObjectiveValue())}))
