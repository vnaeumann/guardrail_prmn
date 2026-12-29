"""Exact Decimal cost-aware model stickiness.

The gateway keeps a session on its current warm-cache provider unless switching
to another eligible provider is strictly cheaper over the expected session
horizon, including the first cold call (cache write / uncached input). Rates are
per million tokens. When a provider omits cache rates, the cache-read rate
defaults to the input rate and the cache-write rate to the input rate; callers
that want warm-cache stickiness should configure ``cache_read_cost`` and
``cache_write_cost`` on the provider.
"""
from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal, ROUND_HALF_UP
from typing import Iterable, Mapping, Sequence

_MILLION = Decimal("1000000")


def _dec(value: object, name: str = "cost") -> Decimal:
    if isinstance(value, bool) or not isinstance(value, (int, float, str, Decimal)):
        raise ValueError(f"{name} must be numeric")
    try:
        number = Decimal(str(value))
    except Exception as exc:
        raise ValueError(f"{name} must be numeric") from exc
    if not number.is_finite() or number < 0:
        raise ValueError(f"{name} must be finite and non-negative")
    return number


@dataclass(frozen=True)
class RateCard:
    input_per_mtok: Decimal
    output_per_mtok: Decimal
    cache_read_per_mtok: Decimal
    cache_write_per_mtok: Decimal

    @classmethod
    def from_values(
        cls,
        input_cost: object,
        output_cost: object,
        cache_read_cost: object | None = None,
        cache_write_cost: object | None = None,
    ) -> "RateCard":
        input_rate = _dec(input_cost, "input_cost")
        output_rate = _dec(output_cost, "output_cost")
        read_rate = (
            _dec(cache_read_cost, "cache_read_cost")
            if cache_read_cost is not None
            else input_rate
        )
        write_rate = (
            _dec(cache_write_cost, "cache_write_cost")
            if cache_write_cost is not None
            else input_rate
        )
        return cls(input_rate, output_rate, read_rate, write_rate)

    def turn_cost(
        self,
        *,
        input_tokens: int,
        output_tokens: int,
        cache_read_tokens: int = 0,
        cache_write_tokens: int = 0,
    ) -> Decimal:
        for value, name in (
            (input_tokens, "input_tokens"),
            (output_tokens, "output_tokens"),
            (cache_read_tokens, "cache_read_tokens"),
            (cache_write_tokens, "cache_write_tokens"),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{name} must be a non-negative integer")
        fresh_tokens = max(0, input_tokens - cache_read_tokens - cache_write_tokens)
        cost = (
            Decimal(fresh_tokens) * self.input_per_mtok
            + Decimal(cache_read_tokens) * self.cache_read_per_mtok
            + Decimal(cache_write_tokens) * self.cache_write_per_mtok
            + Decimal(output_tokens) * self.output_per_mtok
        ) / _MILLION
        return cost.quantize(Decimal("0.000001"), rounding=ROUND_HALF_UP)

    def session_cost(
        self,
        *,
        input_tokens: int,
        output_tokens: int,
        turns: int,
        warm: bool,
        cache_hit_ratio: Decimal,
    ) -> Decimal:
        if isinstance(turns, bool) or not isinstance(turns, int) or turns < 1:
            raise ValueError("turns must be a positive integer")
        if input_tokens < 0 or output_tokens < 0:
            raise ValueError("token counts must be non-negative")
        if not (Decimal(0) <= cache_hit_ratio <= Decimal(1)):
            raise ValueError("cache_hit_ratio must be between 0 and 1")
        cached = int((Decimal(input_tokens) * cache_hit_ratio).to_integral_value(rounding=ROUND_HALF_UP))
        cached = min(input_tokens, max(0, cached))
        total = Decimal(0)
        for turn in range(turns):
            if warm or turn > 0:
                total += self.turn_cost(
                    input_tokens=input_tokens,
                    output_tokens=output_tokens,
                    cache_read_tokens=cached,
                )
            else:
                total += self.turn_cost(
                    input_tokens=input_tokens,
                    output_tokens=output_tokens,
                    cache_write_tokens=cached,
                )
        return total


@dataclass(frozen=True)
class SwitchDecision:
    current_name: str
    chosen_name: str
    switched: bool
    stay_cost: Decimal
    switch_cost: Decimal
    reason: str


def _provider_name(provider: object) -> str:
    name = getattr(provider, "name", None)
    if not isinstance(name, str) or not name:
        raise ValueError("provider needs a name")
    return name


def _rate_card(provider: object) -> RateCard:
    return RateCard.from_values(
        getattr(provider, "input_cost", 0),
        getattr(provider, "output_cost", 0),
        getattr(provider, "cache_read_cost", None),
        getattr(provider, "cache_write_cost", None),
    )


def decide_switch(
    current: object | None,
    candidates: Iterable[object],
    *,
    input_tokens: int,
    output_tokens: int,
    turns: int = 1,
    cache_hit_ratio: object = "0.9",
    expected_prefix_tokens: int | None = None,
) -> SwitchDecision | None:
    """Choose cheapest provider over the horizon; stay unless strictly cheaper.

    ``current`` is the warm-cache provider already used by the session. If it
    is None the cheapest candidate over a cold session is selected. When
    multiple candidates tie, the current provider is kept; otherwise the first
    candidate in input order wins.
    """
    pool = [p for p in candidates if p is not None]
    if not pool:
        return None
    ratio = _dec(cache_hit_ratio, "cache_hit_ratio")
    if ratio > 1:
        raise ValueError("cache_hit_ratio must be <= 1")
    if isinstance(turns, bool) or not isinstance(turns, int) or turns < 1:
        raise ValueError("turns must be a positive integer")
    if isinstance(input_tokens, bool) or not isinstance(input_tokens, int) or input_tokens < 0:
        raise ValueError("input_tokens must be a non-negative integer")
    if isinstance(output_tokens, bool) or not isinstance(output_tokens, int) or output_tokens < 0:
        raise ValueError("output_tokens must be a non-negative integer")
    if expected_prefix_tokens is not None:
        if (
            isinstance(expected_prefix_tokens, bool)
            or not isinstance(expected_prefix_tokens, int)
            or expected_prefix_tokens < 0
        ):
            raise ValueError("expected_prefix_tokens must be a non-negative integer")
        input_tokens = expected_prefix_tokens + input_tokens
    costs: dict[str, tuple[object, Decimal]] = {}
    for provider in pool:
        name = _provider_name(provider)
        if name in costs:
            raise ValueError(f"duplicate provider name {name!r}")
        warm = current is not None and provider is current
        costs[name] = (
            provider,
            _rate_card(provider).session_cost(
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                turns=turns,
                warm=warm,
                cache_hit_ratio=ratio,
            ),
        )
    if current is not None:
        current_name = _provider_name(current)
        if current_name not in costs:
            costs[current_name] = (
                current,
                _rate_card(current).session_cost(
                    input_tokens=input_tokens,
                    output_tokens=output_tokens,
                    turns=turns,
                    warm=True,
                    cache_hit_ratio=ratio,
                ),
            )
        stay_cost = costs[current_name][1]
        ordered = sorted(costs.items(), key=lambda item: (item[1][1], item[0]))
        best_name, (_, best_cost) = ordered[0]
        if best_cost < stay_cost:
            return SwitchDecision(
                current_name=current_name,
                chosen_name=best_name,
                switched=best_name != current_name,
                stay_cost=stay_cost,
                switch_cost=best_cost,
                reason="switch_strictly_cheaper",
            )
        return SwitchDecision(
            current_name=current_name,
            chosen_name=current_name,
            switched=False,
            stay_cost=stay_cost,
            switch_cost=stay_cost,
            reason="stay_warm_cache",
        )
    ordered = sorted(costs.items(), key=lambda item: (item[1][1], item[0]))
    name, (provider, cost) = ordered[0]
    return SwitchDecision(
        current_name=name,
        chosen_name=name,
        switched=False,
        stay_cost=cost,
        switch_cost=cost,
        reason="initial_cheapest",
    )


def usage_cost(provider: object, usage: Mapping[str, object]) -> Decimal:
    """Cost one upstream usage mapping when token fields are present."""
    if not isinstance(usage, Mapping):
        return Decimal("0.000000")
    prompt_tokens = usage.get("prompt_tokens", usage.get("input_tokens", 0))
    completion_tokens = usage.get("completion_tokens", usage.get("output_tokens", 0))
    cached_tokens = 0
    details = usage.get("prompt_tokens_details")
    if isinstance(details, Mapping):
        cached_tokens = details.get("cached_tokens", 0) or 0
    card = _rate_card(provider)
    return card.turn_cost(
        input_tokens=int(prompt_tokens or 0),
        output_tokens=int(completion_tokens or 0),
        cache_read_tokens=int(cached_tokens),
    )
