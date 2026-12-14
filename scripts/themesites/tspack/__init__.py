"""Content of the theme knowledge sites (docs/theme-knowledge-sites.md).

One module per site, named after the site's key in
``backend/data/theme_sites/sites.json``. Each module gives ``files(site)`` (the
site's files as ``FileSpec`` objects, built with the helpers in ``common``) and
``QUESTIONS`` (common questions of the theme and the file each must find
first; tests/test_knowledge_sites.py asks every one). Everything is fictional.
"""
