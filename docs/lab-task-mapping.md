# Synthetic lab task mapping

`forgeproof.lab.mapping.TaskMapping` supplies the task, domain, prompt and source-view methods used by the pinned Harness² adapter protocol. It accepts explicit trusted fixture bytes, lower-case path-safe task and domain IDs, single-component approved filenames and a fresh root. It creates a separate source directory per task and returns task IDs in stable order. Unknown tasks and unsafe names are rejected. The caller must select approved source bytes; this mapping does not discover files or make an independently authorized data-view decision.

This is the mapping portion of the adapter only. It does not execute tasks, export trajectories, create learned entries or provide isolation; those are later tasks. Keep the separately controlled fixture store and its oracle out of supplied source bytes. Test with `python -m unittest discover -s tests -p test_lab_mapping.py`.
