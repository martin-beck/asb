"""Deterministic lifecycle model tests; no BPF or real-kernel qualification."""
import unittest
from replay_task_witness_model import Task, TaskWitness


class ReplayTaskWitnessTest(unittest.TestCase):
    def test_descendants_remain_labelled_after_handler_end(self):
        root=Task(1,100);handler=Task(2,200);child=Task(3,300);grandchild=Task(4,400)
        witness=TaskWitness(root);witness.fork(root,handler)
        witness.begin(handler,7);witness.fork(handler,child);witness.end(handler,7)
        witness.fork(child,grandchild)
        self.assertIsNone(witness.observed_lineage(handler))
        self.assertEqual(witness.observed_lineage(grandchild),{
            'operation':7,'after_apply_end':True,'basis':'observed-fork-lineage-only',
            'causal_ownership':False})
        self.assertEqual(witness.outstanding_after_end(),2)
        witness.exit(child);witness.exit(grandchild)
        self.assertEqual(witness.outstanding_after_end(),0)

    def test_unrelated_and_reused_task_generation_do_not_join(self):
        root=Task(1,100);handler=Task(2,200);child=Task(3,300)
        witness=TaskWitness(root);witness.fork(root,handler);witness.begin(handler,4)
        witness.fork(handler,child);witness.exit(child)
        witness.fork(root,Task(3,301))
        self.assertIsNone(witness.observed_lineage(Task(3,301)))
        self.assertIsNone(witness.observed_lineage(Task(3,300)))

    def test_loss_invalidates_all_joins(self):
        root=Task(1,100);handler=Task(2,200)
        witness=TaskWitness(root);witness.fork(root,handler);witness.begin(handler,3)
        witness.lost()
        self.assertIsNone(witness.observed_lineage(handler))
        self.assertIsNone(witness.outstanding_after_end())

    def test_duplicate_or_unmatched_boundaries_invalidate(self):
        for action in ('duplicate','wrong_end','unknown_fork','active_exit'):
            root=Task(1,100);handler=Task(2,200);witness=TaskWitness(root)
            witness.fork(root,handler);witness.begin(handler,3)
            if action=='duplicate':witness.begin(handler,4)
            elif action=='wrong_end':witness.end(handler,4)
            elif action=='unknown_fork':witness.fork(Task(8,800),Task(9,900))
            else:witness.exit(handler)
            self.assertTrue(witness.loss,action)

    def test_task_generation_must_be_present(self):
        for tid,start in ((0,1),(1,0),(True,1),(1,True)):
            with self.assertRaises(ValueError):Task(tid,start)

    def test_conflicting_live_tid_invalidates_and_none_is_not_operation(self):
        root=Task(1,100);handler=Task(2,200);witness=TaskWitness(root)
        witness.fork(root,handler);witness.begin(handler,None)
        self.assertTrue(witness.loss)
        witness=TaskWitness(root);witness.fork(root,handler);witness.fork(root,Task(2,201))
        self.assertTrue(witness.loss)


if __name__ == '__main__':unittest.main()
