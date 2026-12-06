import copy
import os
import sys
import unittest

sys.path.insert(0, os.environ["SRC"])
from interval_sched import schedule


def J(i, d=1, **kw):
    return dict(id=i, duration=d, **kw)


def R(i, w, s, f, late=False):
    return {"id": i, "worker": w, "start": s, "finish": f, "late": late}


class H(unittest.TestCase):
    def run_(self, jobs, workers, want):
        got = schedule(jobs, workers)
        self.assertEqual(got, [R(*x) for x in want])

    def err(self, exc, jobs, workers=1, msg=None):
        with self.assertRaises(exc) as cm:
            schedule(jobs, workers)
        if msg is not None:
            self.assertEqual(str(cm.exception), msg)

    # ---- ranking
    def test_priority_higher_first(self):
        self.run_([J('a', 2), J('b', 1, priority=2), J('c', 1, priority=1)], 1,
                  [('b', 0, 0, 1), ('c', 0, 1, 2), ('a', 0, 2, 4)])

    def test_negative_priority(self):
        self.run_([J('a', priority=-1), J('b', priority=-5), J('c')], 1,
                  [('c', 0, 0, 1), ('a', 0, 1, 2), ('b', 0, 2, 3)])

    def test_deadline_tiebreak_none_last(self):
        self.run_([J('a', deadline=10), J('b', deadline=5), J('c'), J('d', deadline=-1)], 1,
                  [('d', 0, 0, 1, True), ('b', 0, 1, 2), ('a', 0, 2, 3), ('c', 0, 3, 4)])

    def test_priority_beats_deadline(self):
        self.run_([J('a', deadline=1), J('b', priority=1)], 1, [('b', 0, 0, 1), ('a', 0, 1, 2, True)])

    def test_release_tiebreak(self):
        self.run_([J('x', 3, priority=9), J('a', release=2), J('b', release=0)], 1,
                  [('x', 0, 0, 3), ('b', 0, 3, 4), ('a', 0, 4, 5)])
        self.run_([J('x', 3, priority=9), J('a', release=2, deadline=9), J('b', deadline=9)], 1,
                  [('x', 0, 0, 3), ('b', 0, 3, 4), ('a', 0, 4, 5)])

    def test_id_order_case_insensitive(self):
        ids = ['b', 'B', 'job9', 'a', 'c', 'job10', 'A']
        got = [r['id'] for r in schedule([J(i) for i in ids], 1)]
        self.assertEqual(got, ['A', 'a', 'B', 'b', 'c', 'job10', 'job9'])

    def test_id_order_not_plain(self):
        got = [r['id'] for r in schedule([J('Zeta'), J('alpha'), J('Beta')], 1)]
        self.assertEqual(got, ['alpha', 'Beta', 'Zeta'])

    # ---- workers
    def test_lowest_numbered_idle_worker(self):
        self.run_([J('a', 5), J('b', 1), J('c', 3), J('d', 2), J('e', 1)], 3,
                  [('a', 0, 0, 5), ('b', 1, 0, 1), ('c', 2, 0, 3), ('d', 1, 1, 3), ('e', 1, 3, 4)])

    def test_best_job_gets_lowest_worker(self):
        self.run_([J('a', 4), J('b', 4, priority=3), J('c', 4, priority=1)], 3,
                  [('b', 0, 0, 4), ('c', 1, 0, 4), ('a', 2, 0, 4)])

    def test_dependent_not_tied_to_parent_worker(self):
        self.run_([J('x', 2, priority=1), J('a', 3), J('b', 1, deps=['a'])], 2,
                  [('x', 0, 0, 2), ('a', 1, 0, 3), ('b', 0, 3, 4)])

    def test_more_workers_than_jobs(self):
        self.run_([J('a', 2), J('b', 2, release=1)], 5, [('a', 0, 0, 2), ('b', 1, 1, 3)])

    # ---- time and readiness
    def test_dependency_finish_inclusive(self):
        self.run_([J('a', 2), J('b', 1, deps=['a'])], 2, [('a', 0, 0, 2), ('b', 0, 2, 3)])

    def test_release_while_others_busy(self):
        self.run_([J('a', 10), J('b', 2, release=3)], 2, [('a', 0, 0, 10), ('b', 1, 3, 5)])

    def test_idle_until_release(self):
        self.run_([J('a', 1, release=5)], 1, [('a', 0, 5, 6)])
        self.run_([J('a', 1, release=5), J('b', 1, release=7)], 1, [('a', 0, 5, 6), ('b', 0, 7, 8)])

    def test_no_preemption_no_waiting(self):
        self.run_([J('b', 10, release=2), J('a', 1, release=3, priority=9)], 1, [('b', 0, 2, 12), ('a', 0, 12, 13)])
        self.run_([J('low', 3), J('high', 1, release=1, priority=5)], 1, [('low', 0, 0, 3), ('high', 0, 3, 4)])

    def test_dep_with_later_release(self):
        self.run_([J('b', 1, deps=['a']), J('a', 1, release=4)], 2, [('a', 0, 4, 5), ('b', 0, 5, 6)])
        self.run_([J('a', 1), J('b', 1, deps=['a'], release=6)], 1, [('a', 0, 0, 1), ('b', 0, 6, 7)])

    def test_multiple_deps(self):
        self.run_([J('a', 1), J('b', 4), J('c', 1, deps=['a', 'b'], priority=9), J('d', 3)], 2,
                  [('a', 0, 0, 1), ('b', 1, 0, 4), ('d', 0, 1, 4), ('c', 0, 4, 5)])

    def test_duplicate_deps_allowed(self):
        self.run_([J('a', 2), J('b', 1, deps=['a', 'a'])], 1, [('a', 0, 0, 2), ('b', 0, 2, 3)])

    # ---- zero durations
    def test_zero_duration_unlocks_same_instant(self):
        self.run_([J('Z', 0, priority=1), J('A', 1), J('B', 1, priority=5, deps=['Z'])], 1,
                  [('Z', 0, 0, 0), ('B', 0, 0, 1), ('A', 0, 1, 2)])

    def test_zero_duration_chain(self):
        self.run_([J('L', 5, priority=-1), J('z3', 0, deps=['z2']), J('z2', 0, deps=['z1']), J('z1', 0)], 1,
                  [('z1', 0, 0, 0), ('z2', 0, 0, 0), ('z3', 0, 0, 0), ('L', 0, 0, 5)])

    def test_zero_duration_output_order(self):
        self.run_([J('L', 5, priority=2), J('Z', 0, priority=1), J('Y', 1, deps=['Z'])], 2,
                  [('L', 0, 0, 5), ('Z', 1, 0, 0), ('Y', 1, 0, 1)])
        self.run_([J('b', 0), J('a', 0, deps=['b']), J('c', 0)], 3,
                  [('b', 0, 0, 0), ('a', 0, 0, 0), ('c', 0, 0, 0)])

    def test_zero_duration_frees_worker_zero(self):
        self.run_([J('a', 0), J('b', 3), J('c', 3)], 2, [('a', 0, 0, 0), ('b', 0, 0, 3), ('c', 1, 0, 3)])

    # ---- lateness
    def test_late_flag(self):
        self.run_([J('a', 2, deadline=2), J('b', 2, deadline=3), J('c', 0, deadline=4), J('d', 1, deadline=-3),
                   J('e', 1, release=5, deadline=1)], 1,
                  [('d', 0, 0, 1, True), ('a', 0, 1, 3, True), ('b', 0, 3, 5, True), ('e', 0, 5, 6, True),
                   ('c', 0, 6, 6, True)])
        self.run_([J('a', 2, deadline=2), J('b', 0, deadline=0)], 2, [('b', 0, 0, 0), ('a', 0, 0, 2)])

    def test_mixed_scenario(self):
        jobs = [J('A', 3), J('B', 2, priority=1), J('C', 1, deps=['B'], deadline=3), J('D', 0, deps=['A']),
                J('E', 2, deps=['D'], release=1, deadline=5), J('F', 4, priority=2, release=2)]
        self.run_(jobs, 2, [('B', 0, 0, 2), ('A', 1, 0, 3), ('F', 0, 2, 6), ('C', 1, 3, 4, True), ('D', 1, 4, 4),
                            ('E', 1, 4, 6, True)])

    def test_output_shape_and_input_untouched(self):
        jobs = [J('a', 2, deps=['b'], priority=1, release=1, deadline=None), J('b', 1)]
        before = copy.deepcopy(jobs)
        out = schedule(jobs, 1)
        self.assertEqual(jobs, before)
        for r in out:
            self.assertEqual(set(r), {'id', 'worker', 'start', 'finish', 'late'})
            self.assertIs(type(r['late']), bool)
        self.assertEqual(schedule([], 3), [])

    # ---- validation
    def test_type_errors(self):
        self.err(TypeError, (J('a'),))
        self.err(TypeError, None)
        for w in [True, 1.0, '2', None]:
            self.err(TypeError, [J('a')], w)
        for job in [['a', 1], 'a', J(5), J('a', True), J('a', 1.0), J('a', release=None), J('a', release=True),
                    J('a', deadline=True), J('a', deadline=1.5), J('a', priority=False), J('a', priority='1'),
                    J('a', deps=('b',)), J('a', deps='b'), J('a', deps=[1]), J('a', deps=None)]:
            self.err(TypeError, [job], msg=None)

    def test_value_errors(self):
        for w in [0, -1]:
            self.err(ValueError, [J('a')], w)
        for job in [{'id': 'a'}, {'duration': 1}, J('a', name='x'), J(''), J('a', -1), J('a', release=-1)]:
            self.err(ValueError, [job])

    def test_allowed_values(self):
        self.run_([J('a', 1, deadline=-5, priority=-10, release=0, deps=[])], 1, [('a', 0, 0, 1, True)])

    def test_validation_order(self):
        self.err(ValueError, [5], 0)
        self.err(TypeError, 'x', 0)
        self.err(TypeError, [{'id': 5, 'duration': -1}])
        self.err(ValueError, [{'id': 'a', 'duration': -1, 'release': True}])
        self.err(ValueError, [{'id': 5, 'duration': 1, 'x': 1}])
        self.err(ValueError, [J('a', release=-1, priority=True)])
        self.err(TypeError, [J('a', release=1, priority=True, deps=[3])])
        self.err(TypeError, [J('a'), J('a'), J('b', True)])
        self.err(TypeError, [J('a', deps=['zz']), J('b', deps=[7])])
        self.err(ValueError, [J('a', deps=['zz']), J('a')], msg="duplicate job id 'a'")
        self.err(ValueError, [J('a', deps=['a', 'q'])], msg="unknown dependency 'q' of job 'a'")

    def test_duplicate_message(self):
        self.err(ValueError, [J('a'), J('b'), J('b'), J('a')], msg="duplicate job id 'b'")
        self.err(ValueError, [J('x'), J("it's"), J("it's")], msg='duplicate job id "it\'s"')

    def test_unknown_dependency_message(self):
        self.err(ValueError, [J('x', deps=['m']), J('y', deps=['n'])], msg="unknown dependency 'm' of job 'x'")
        self.err(ValueError, [J('x', deps=['y', 'n', 'm']), J('y')], msg="unknown dependency 'n' of job 'x'")
        self.err(ValueError, [J('x', deps=['X'])], msg="unknown dependency 'X' of job 'x'")

    def test_cycle_basic(self):
        self.err(ValueError, [J('a', deps=['a'])], msg="dependency cycle: 'a' -> 'a'")
        self.err(ValueError, [J('b', deps=['a']), J('a', deps=['b'])], msg="dependency cycle: 'a' -> 'b' -> 'a'")
        self.err(ValueError, [J('a', deps=['c']), J('c', deps=['b', 'a']), J('b', deps=['a'])],
                 msg="dependency cycle: 'a' -> 'c' -> 'a'")

    def test_cycle_start_is_smallest_on_cycle(self):
        self.err(ValueError, [J('a', deps=['b']), J('b', deps=['c']), J('c', deps=['b'])],
                 msg="dependency cycle: 'b' -> 'c' -> 'b'")
        self.err(ValueError, [J('a', deps=['e']), J('c', deps=['d']), J('d', deps=['c']), J('b', deps=['e']),
                              J('e', deps=['b'])], msg="dependency cycle: 'b' -> 'e' -> 'b'")
        self.err(ValueError, [J('B', deps=['a']), J('a', deps=['B'])], msg="dependency cycle: 'a' -> 'B' -> 'a'")
        self.err(ValueError, [J('z', deps=['z']), J('c', deps=['b']), J('b', deps=['c'])],
                 msg="dependency cycle: 'b' -> 'c' -> 'b'")

    def test_cycle_shortest_then_smallest(self):
        self.err(ValueError, [J('a', deps=['b', 'd', 'a']), J('b', deps=['a']), J('d', deps=['a'])],
                 msg="dependency cycle: 'a' -> 'a'")
        self.err(ValueError, [J('a', deps=['b', 'd']), J('b', deps=['c']), J('c', deps=['a']), J('d', deps=['a'])],
                 msg="dependency cycle: 'a' -> 'd' -> 'a'")
        self.err(ValueError, [J('a', deps=['c', 'b']), J('b', deps=['a']), J('c', deps=['a'])],
                 msg="dependency cycle: 'a' -> 'b' -> 'a'")
        self.err(ValueError, [J('a', deps=['c', 'b']), J('b', deps=['z']), J('c', deps=['y']), J('z', deps=['a']),
                              J('y', deps=['a'])], msg="dependency cycle: 'a' -> 'b' -> 'z' -> 'a'")
        self.err(ValueError, [J('a', deps=['x', 'y']), J('x', deps=['z']), J('y', deps=['a']), J('z', deps=['a'])],
                 msg="dependency cycle: 'a' -> 'y' -> 'a'")
        self.err(ValueError, [J('a', deps=['B', 'c']), J('B', deps=['d']), J('c', deps=['a']), J('d', deps=['a'])],
                 msg="dependency cycle: 'a' -> 'c' -> 'a'")
        self.err(ValueError, [J('a', deps=['C', 'b']), J('b', deps=['a']), J('C', deps=['a'])],
                 msg="dependency cycle: 'a' -> 'b' -> 'a'")


unittest.main()
