"""The surface mapper: place each finding on one of the guide's nine surfaces."""

from __future__ import annotations

from dataclasses import dataclass

from ..cbom import Bom

SURFACES = (
    "settlement-outputs",
    "bridge-covenant",
    "proof-system",
    "data-commitments",
    "consensus-sequencer",
    "execution-accounts",
    "evm-precompiles",
    "oracle-attestation",
    "light-clients",
)

# A finding kind that always lands on one surface.
BY_KIND = {
    "proof-verify": "proof-system",
    "curve-other": "evm-precompiles",
}

# The surfaces a kind can land on, when the kind alone does not decide it. An
# authority key is placed by what it controls instead, below.
CANDIDATES = {
    "sig-verify": ("execution-accounts", "evm-precompiles", "oracle-attestation", "bridge-covenant"),
    "authority": SURFACES,
    "dependency": ("oracle-attestation", "light-clients", "data-commitments"),
    "offchain": ("bridge-covenant", "consensus-sequencer", "oracle-attestation"),
}

# A role, set by the scan or by hand, decides it.
BY_ROLE = {
    "user": "execution-accounts",
    "oracle": "oracle-attestation",
    "bridge": "bridge-covenant",
    "committee": "bridge-covenant",
    "sequencer": "consensus-sequencer",
    "validator": "consensus-sequencer",
    "light-client": "light-clients",
    "hasher": "data-commitments",
    "commitment": "data-commitments",
}


@dataclass(frozen=True)
class Placement:
    ref: str
    surface: str | None
    how: str  # given, role, kind, controls, undetermined, invalid
    candidates: tuple[str, ...] = ()


def _ordered(surfaces: set[str]) -> tuple[str, ...]:
    return tuple(s for s in SURFACES if s in surfaces)


def map_surfaces(bom: Bom) -> list[Placement]:
    """Set `surface` where the CBOM lacks it and it can be decided; report the rest.

    An authority key sits on the surface of the contracts it controls (the
    components that depend on it), so it is placed after everything else.
    """
    out: dict[str, Placement] = {}
    authorities = []
    for c in bom:
        given = c.prop("surface")
        finding = c.prop("finding")
        role = c.prop("role")
        if given is not None:
            if given in SURFACES:
                out[c.ref] = Placement(c.ref, given, "given")
            else:
                out[c.ref] = Placement(c.ref, None, "invalid", (given,))
            continue
        if role in BY_ROLE:
            surface, how = BY_ROLE[role], "role"
        elif finding in BY_KIND:
            surface, how = BY_KIND[finding], "kind"
        elif finding == "authority":
            authorities.append(c)
            continue
        elif finding in CANDIDATES or c.kind == "algorithm":
            out[c.ref] = Placement(c.ref, None, "undetermined", CANDIDATES.get(finding, ()))
            continue
        else:
            continue
        c.set_prop("surface", surface)
        out[c.ref] = Placement(c.ref, surface, how)
    for c in authorities:
        controlled = _ordered({s for d in bom.dependents(c.ref) if (s := d.prop("surface")) in SURFACES})
        if len(controlled) == 1:
            c.set_prop("surface", controlled[0])
            out[c.ref] = Placement(c.ref, controlled[0], "controls")
        else:
            out[c.ref] = Placement(c.ref, None, "undetermined", controlled or CANDIDATES["authority"])
    return [out[r] for r in sorted(out)]
