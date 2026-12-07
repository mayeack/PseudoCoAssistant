"""Client Value setup tooling (4.35.0, docs/client-value-operations.md).

Shared by the scripts beside this package: push_controls.py,
push_evaluators.py, setup_stream.py, provision_client_groups.py and
drive_scenarios.py. Nothing here talks to a live system on import; every
network call goes through a transport the caller hands in, so the tests run
each script against a fake one.
"""
