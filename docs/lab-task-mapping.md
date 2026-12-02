# Synthetic lab task mapping

`forgeproof.lab.mapping.TaskMapping` supplies the task, domain, prompt and source-view methods used by the pinned Harness² adapter protocol. It accepts explicit trusted fixture bytes, lower-case path-safe task and domain IDs, single-component approved filenames and a fresh root. It creates a separate source directory per task and returns task IDs in stable order. Unknown tasks and unsafe names are rejected. The caller must select approved source bytes; this mapping does not discover files or make an independently authorized data-view decision.

This is the mapping portion of the adapter only. It does not execute tasks, export trajectories, create learned entries or provide isolation; those are later tasks. Keep the separately controlled fixture store and its oracle out of supplied source bytes. Test with `python -m unittest discover -s tests -p test_lab_mapping.py`.

For the pinned upstream source-copy check after extracting the archive described in [the reproduction notes](reproductions/harness2.md), run `PYTHONPATH=.:/path/to/harness2-6868817518876de8fd170c6a8354daca273b6191 python scripts/check_harness_source.py`. This checks the actual upstream source-copy entry point, not the later execution protocol.
