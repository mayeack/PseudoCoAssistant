"""AI Trust Console (docs/trust-console.md): the facilitator's page for the
synthetic Duo sign-in scenarios, the lab passcodes and the workshop code.

- ``engine`` runs the same command-line tools the facilitator would type, as
  subprocesses, and answers their prompts. It holds no sign-in logic.
- ``guard`` keeps the page and its API to browsers that unlocked Settings.

The tools, the registry and their state live outside the repository, in
``TRUST_CONSOLE_HOME`` (``~/.pseudoco-lab5``). A host without that folder has
no console: the page and every route answer 404.
"""
