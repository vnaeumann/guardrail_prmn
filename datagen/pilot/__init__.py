"""v5.1 pilot: 500 mixed rows with carriers, exact spans and a core manifest.

Layout::

    templates.py   carrier library; render() -> (text, span)
    build.py       quota plan, row builder, manifest writer

The pilot is deterministic per ``(corpus_version, batch_id, row_id)``; the
slice plan is a seeded shuffle, so a rebuild of the same batch is byte-stable.
"""
