"""v5.1 datagen core: schema, seeds, registry, manifest, dedup and CLI."""

from .dedup import Deduper
from .manifest import build_batch, iter_rows, verify_batch, verify_chain
from .registry import generator, list_generators
from .schema import Row, export_json_schema, sha256_hex
from .seeds import batch_seed, rng, seed_hex

__all__ = [
    "Deduper",
    "Row",
    "batch_seed",
    "build_batch",
    "export_json_schema",
    "generator",
    "iter_rows",
    "list_generators",
    "rng",
    "seed_hex",
    "sha256_hex",
    "verify_batch",
    "verify_chain",
]
