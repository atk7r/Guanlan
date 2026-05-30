"""Deterministic surface-level term canonicalization for the feature store.

Stage 1 (this module) only performs *surface* normalization that code can do
exactly and reproducibly:

- NFKC (full-width / half-width and compatibility folding)
- whitespace folding
- case folding
- version / build suffix stripping for technology fields (``nginx/1.20`` -> ``nginx``)
- separator unification for technology fields (``harbor_registry`` -> ``harbor-registry``)

Semantic synonym merging (e.g. ``统一认证`` == ``统一身份认证``) is intentionally
NOT done here -- code cannot do it reliably. That is left to an optional AI
resolver injected at Stage 2 via ``TermResolver(ai_resolver=...)``.

Invariants:
- The stored canonical key keeps its original display form; normalization is
  only used as a *match key*.
- Existing canonical keys are frozen: an incoming term may map onto an existing
  canonical, but existing canonicals are never renamed, split, or merged.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any, Callable

# Technology fields whose values look like "name/version (build)".
_TECH_FIELDS = {"server", "product", "app", "banner"}
_SEPARATOR_RE = re.compile(r"[ _\-]+")

Decision = dict[str, Any]
Resolution = tuple[str, Decision]
# Stage 2 hook: (field, term, existing_canonicals) -> (canonical, decision) | None
AiResolver = Callable[[str, str, list[str]], Resolution | None]


def surface_normalize(field: str, term: str) -> str:
    """Return a deterministic match key for *term* (not the stored display form)."""
    text = unicodedata.normalize("NFKC", str(term or ""))
    text = " ".join(text.split()).strip()
    if field in _TECH_FIELDS and text:
        text = text.split("/", 1)[0].strip()       # drop version / build tail
        text = _SEPARATOR_RE.sub("-", text)         # unify separators
    return text.lower()


class TermResolver:
    """Resolve an incoming ``(field, term)`` to a canonical feature-store key.

    Resolution order:
      1. surface-normalized match against an existing canonical key or alias
      2. (optional) AI residual resolver -- Stage 2, only consulted when injected
      3. otherwise the term itself becomes a new canonical key

    When ``surface`` is False the resolver is an identity map, i.e. behaviour is
    byte-for-byte identical to the pre-canonicalization feature store.
    """

    def __init__(
        self,
        store: dict[str, Any],
        *,
        surface: bool = True,
        ai_resolver: AiResolver | None = None,
    ) -> None:
        self._surface = surface
        self._ai_resolver = ai_resolver
        self._index: dict[tuple[str, str], str] = {}
        self._canonicals: dict[str, list[str]] = {}
        features = store.get("features") if isinstance(store.get("features"), dict) else {}
        for field_name, terms in features.items():
            if not isinstance(terms, dict):
                continue
            for canonical, record in terms.items():
                self._register(field_name, canonical, canonical)
                aliases = record.get("aliases") if isinstance(record, dict) else None
                for alias in aliases or []:
                    self._register(field_name, canonical, alias)

    def __call__(self, field: str, term: str) -> Resolution:
        return self.resolve(field, term)

    def resolve(self, field: str, term: str) -> Resolution:
        if not self._surface:
            return term, {"by": "identity"}
        norm = surface_normalize(field, term)
        hit = self._index.get((field, norm))
        if hit is not None:
            return hit, {"by": "exact" if hit == term else "surface_norm"}
        if self._ai_resolver is not None:
            proposed = self._ai_resolver(field, term, list(self._canonicals.get(field, [])))
            canonical = _accept_ai_proposal(proposed, field, term)
            if canonical is not None:
                self._register(field, canonical, term, norm=norm)
                return canonical, dict(proposed[1]) | {"by": "ai"}  # type: ignore[index]
        self._register(field, term, term, norm=norm)
        return term, {"by": "new"}

    def _register(self, field: str, canonical: str, variant: str, norm: str | None = None) -> None:
        key = norm if norm is not None else surface_normalize(field, variant)
        self._index.setdefault((field, key), canonical)
        bucket = self._canonicals.setdefault(field, [])
        if canonical not in bucket:
            bucket.append(canonical)


def make_alias_map_resolver(alias_map: dict[str, Any] | None, min_confidence: float = 0.85) -> AiResolver:
    """Build an AiResolver from a precomputed alias map (no LLM call here).

    The map is produced out-of-band by the ``term_canonicalizer`` skill in the
    shape ``{field: {variant: {"canonical": str, "confidence": float}}}`` (a bare
    string value is accepted as shorthand with confidence 1.0). Only mappings at
    or above *min_confidence* are honored; ``canonical`` of ``null`` means "keep
    as a new term" and is ignored here.
    """
    norm_index: dict[tuple[str, str], str] = {}
    for field, entries in (alias_map or {}).items():
        if not isinstance(entries, dict):
            continue
        for variant, spec in entries.items():
            canonical, confidence = _alias_spec(spec)
            if canonical and confidence >= min_confidence:
                norm_index[(str(field), surface_normalize(str(field), str(variant)))] = canonical

    def resolver(field: str, term: str, existing: list[str]) -> Resolution | None:
        canonical = norm_index.get((field, surface_normalize(field, term)))
        if not canonical:
            return None
        return canonical, {"source": "term_canonicalizer"}

    return resolver


def _alias_spec(spec: Any) -> tuple[str | None, float]:
    if isinstance(spec, dict):
        canonical = spec.get("canonical")
        if canonical in (None, "", "null"):
            return None, 0.0
        return str(canonical).strip(), float(spec.get("confidence") or 0.0)
    if isinstance(spec, str):
        return spec.strip() or None, 1.0
    return None, 0.0


def _accept_ai_proposal(proposed: Resolution | None, field: str, term: str) -> str | None:
    """Validate an AI proposal under the freeze + no-op guards.

    Existing canonicals are already frozen automatically: they hit the exact /
    surface match before the AI resolver is ever consulted. Here we only reject
    empty proposals, self-maps, and proposals whose surface form equals the term
    (which would not be a semantic merge at all).
    """
    if not proposed:
        return None
    canonical = str(proposed[0] or "").strip()
    if not canonical or canonical == term:
        return None
    if surface_normalize(field, canonical) == surface_normalize(field, term):
        return None
    return canonical
