"""interval_sched: deterministic non-preemptive list scheduling of jobs on workers.

    schedule(jobs: list[dict], workers: int) -> list[dict]

Time is integer.  `workers` identical workers are numbered 0 .. workers-1.
Each job runs once, on one worker, without interruption, for exactly its
duration.  The input is never modified.

1. Input
--------
`jobs` must be a list (a tuple or other iterable is a TypeError).  `workers`
must be an int (bool is NOT an int here: True is a TypeError) and >= 1, else
ValueError.  Each job must be a dict (else TypeError) with these keys:

    "id"        required; a non-empty str
    "duration"  required; an int >= 0 (0 is allowed, see 3)
    "release"   optional, default 0; an int >= 0: the job may not start
                before this time
    "deadline"  optional, default None; None or any int (it may be negative
                or before the release): only used for ranking and "late"
    "priority"  optional, default 0; any int; HIGHER runs first
    "deps"      optional, default []; a list (not a tuple) of str ids of jobs
                that must finish before this job may start.  Listing an id
                twice means the same as once.

Wherever an int is required, bool is rejected (TypeError).  A wrong type is a
TypeError; a right type with a bad value (negative duration, empty id, ...),
a missing required key or any other key is a ValueError.

Checks are made in this order and the first failure is raised:
  a. the type of `jobs`, then the type and value of `workers`;
  b. each job in input order, its keys/fields in the order: dict type,
     unknown or missing keys, id, duration, release, deadline, priority,
     deps (list type, then each element's type);
  c. duplicate ids: the first job (input order) whose id was already used
     raises ValueError("duplicate job id 'x'");
  d. unknown dependencies: the first job in input order with a dep that is
     no job's id, and its first such dep in list order, raises
     ValueError("unknown dependency 'd' of job 'x'");
  e. dependency cycles (a job depending on itself is a cycle), see 4.
In these messages each id is shown with Python's repr() (so 'x' above is
repr("x")).

2. Id order
-----------
Wherever ids are compared ("id order"), they are compared case-insensitively
first (by str.lower()), and ids that are equal ignoring case by plain code
point order: "a" < "B" < "b" < "c", "A" < "a", "job10" < "job9".

3. Simulation
-------------
The clock starts at t = 0.  A job is READY at time t when it has not started,
release <= t, and every dependency has FINISHED at a time <= t (a job may
start exactly when its last dependency finishes).  A worker is IDLE at t when
it runs no job at t; a worker whose job finishes at t is idle at t.

At each time t, repeat until no idle worker or no ready job remains: take
the best ready job and start it at t on the LOWEST-NUMBERED idle worker.
A job with duration 0 finishes at t immediately, so its worker is idle again
at t and jobs depending on it may become ready at this same t and are
considered in the very next pick.  The best job is decided by, in order:
  1. higher priority;
  2. earlier deadline; a job without a deadline ranks after every job that
     has one;
  3. earlier release;
  4. id order (2).
Then t advances to the next time > t at which a running job finishes or a
not-yet-started job is released, and the process repeats until every job
has started.  Workers never stay idle while a job is ready, and a running
job is never interrupted, even for a better job that becomes ready later.

A job is LATE when it has a deadline and finish > deadline (finishing
exactly at the deadline is on time).  A late job is still scheduled
normally; lateness never changes the schedule.

4. Cycles
---------
If the dependency graph has a cycle, raise ValueError whose message is
"dependency cycle: " followed by the ids of one cycle, each shown with
repr(), joined by " -> ", starting and ending with the same id, where
"a -> b" means a depends on b.  The cycle reported is chosen as follows:
let s be the smallest id (in id order) of all jobs that lie on any cycle;
report the SHORTEST cycle that starts and ends at s; among several shortest
ones, the one whose sequence of ids is smallest, comparing ids position by
position in id order.  Examples: "dependency cycle: 'a' -> 'a'" (a depends
on itself), "dependency cycle: 'a' -> 'c' -> 'a'".

5. Output
---------
A list with one dict per job:
    {"id": str, "worker": int, "start": int, "finish": int, "late": bool}
where finish = start + duration.  It is sorted by start, then worker, then
the order in which the jobs were started (zero-duration jobs can share a
start and a worker).  No other keys.  schedule([], n) == [].

Example:
    schedule([{"id": "a", "duration": 2}, {"id": "b", "duration": 1,
              "deps": ["a"], "deadline": 2}], 2) ==
        [{"id": "a", "worker": 0, "start": 0, "finish": 2, "late": False},
         {"id": "b", "worker": 0, "start": 2, "finish": 3, "late": True}]
"""


def schedule(jobs: list, workers: int) -> list:
    raise NotImplementedError
