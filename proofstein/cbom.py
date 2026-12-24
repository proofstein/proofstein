# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Ottenheimer GmbH
"""Parsing CycloneDX CBOMs into a tool-neutral shape.

Every rule in this module is applied to every tool identically; no branch
depends on which tool produced a document (``tests/test_no_tool_specific_logic.py``).

Locations are read from ``evidence.occurrences[]`` and from ``properties[]``
entries named in ``LOCATION_PROPERTY_NAMES`` and ``LINE_PROPERTY_NAMES``.
Algorithm identity is read from the component name, ``cryptoProperties.oid``
through ``OID_ALGORITHMS``, and the fields listed in :func:`extract_names`.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from .matching import families, normalize_tokens

# ---------------------------------------------------------------------------
# Location extraction
# ---------------------------------------------------------------------------

# Property names that carry a source file path. Case-insensitive.
LOCATION_PROPERTY_NAMES = frozenset(
    {
        "srcfile",
        "sourcefile",
        "source_file",
        "location",
        "filepath",
        "file_path",
        "file",
        "path",
    }
)

# Property names that carry a line number. Case-insensitive.
LINE_PROPERTY_NAMES = frozenset({"line", "linenumber", "line_number", "startline", "start_line"})

# ---------------------------------------------------------------------------
# Algorithm identity
# ---------------------------------------------------------------------------

# OID -> canonical algorithm name, for components identified by OID.
OID_ALGORITHMS: dict[str, str] = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.113549.1.1.5": "SHA1withRSA",
    "1.2.840.113549.1.1.8": "MGF1",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.113549.1.1.11": "SHA256withRSA",
    "1.2.840.113549.3.7": "3DES",
    "1.2.840.10045.2.1": "EC",
    "1.2.840.10045.3.1.7": "P-256",
    "1.2.840.10045.4.3.2": "SHA256withECDSA",
    "1.3.101.110": "X25519",
    "1.3.101.112": "Ed25519",
    "1.3.132.0.34": "P-384",
    "2.16.840.1.101.3.4.1.2": "AES-128-CBC",
    "2.16.840.1.101.3.4.1.6": "AES-128-GCM",
    "2.16.840.1.101.3.4.1.22": "AES-192-CBC",
    "2.16.840.1.101.3.4.1.26": "AES-192-GCM",
    "2.16.840.1.101.3.4.1.42": "AES-256-CBC",
    "2.16.840.1.101.3.4.1.46": "AES-256-GCM",
    "2.16.840.1.101.3.4.2.1": "SHA-256",
    "2.16.840.1.101.3.4.2.2": "SHA-384",
    "2.16.840.1.101.3.4.2.3": "SHA-512",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.16.840.1.101.3.4.4.1": "ML-KEM-512",
    "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
    "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
}

CRYPTO_COMPONENT_TYPE = "cryptographic-asset"

#: Component types that describe a dependency rather than a cryptographic
#: construct. They are ingested as dependency-kind: eligible to satisfy a
#: layer-5 plant, and excluded from the crypto-claim accounting in both
#: directions.
DEPENDENCY_COMPONENT_TYPES = frozenset({"library", "framework"})


@dataclass
class Occurrence:
    """One reported evidence location."""

    file: str | None
    line: int | None
    #: Which documented shape this came from; recorded for evidence-quality
    #: reporting, never for scoring.
    source: str = "evidence.occurrences"


@dataclass
class ReportedAsset:
    """One cryptographic asset as a generator reported it."""

    names: list[str] = field(default_factory=list)
    asset_type: str | None = None
    oid: str | None = None
    occurrences: list[Occurrence] = field(default_factory=list)
    index: int = -1

    #: True for a component describing a dependency rather than a cryptographic
    #: construct. Such an asset may satisfy a layer-5 plant and takes no part in
    #: crypto-claim precision. A component carrying ``cryptoProperties`` is never
    #: dependency-kind, whatever its declared type.
    is_dependency: bool = False

    @property
    def has_location(self) -> bool:
        return any(o.file for o in self.occurrences)

    @property
    def has_line(self) -> bool:
        return any(o.file and o.line is not None for o in self.occurrences)

    @property
    def uses_spec_evidence(self) -> bool:
        return any(o.source == "evidence.occurrences" for o in self.occurrences)


def unwrap_bom(document: Any) -> dict:
    """Return the BOM object from the shapes generators and runners produce.

    Accepts a bare BOM, a ``{"bom": {...}}`` wrapper, and a single-element list.
    """
    seen = 0
    while seen < 8:
        seen += 1
        if isinstance(document, list):
            if not document:
                return {}
            document = document[0]
            continue
        if isinstance(document, dict) and isinstance(document.get("bom"), dict):
            document = document["bom"]
            continue
        break
    return document if isinstance(document, dict) else {}


def iter_components(bom: dict):
    """Yield every component in a BOM, including nested sub-components."""
    stack = list(bom.get("components") or [])
    while stack:
        component = stack.pop()
        if not isinstance(component, dict):
            continue
        yield component
        nested = component.get("components")
        if isinstance(nested, list):
            stack.extend(nested)


def _coerce_line(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    if isinstance(value, str):
        try:
            parsed = int(value.strip())
        except ValueError:
            return None
        return parsed if parsed > 0 else None
    return None


def _properties_occurrence(component: dict) -> Occurrence | None:
    """Build an occurrence from ``properties[]`` name/value pairs."""
    properties = component.get("properties")
    if not isinstance(properties, list):
        return None

    file_value: str | None = None
    line_value: int | None = None

    for prop in properties:
        if not isinstance(prop, dict):
            continue
        name = str(prop.get("name", "")).strip().lower()
        # Generators namespace these, e.g. "cdx:cbom:SrcFile".
        leaf = name.rsplit(":", 1)[-1]
        value = prop.get("value")
        if leaf in LOCATION_PROPERTY_NAMES and isinstance(value, str) and value.strip():
            if file_value is None:
                file_value = value.strip()
        elif leaf in LINE_PROPERTY_NAMES and line_value is None:
            line_value = _coerce_line(value)

    if file_value is None and line_value is None:
        return None
    return Occurrence(file=file_value, line=line_value, source="properties")


def extract_occurrences(component: dict) -> list[Occurrence]:
    """Return every reported location for a component, from all known shapes."""
    found: list[Occurrence] = []

    evidence = component.get("evidence")
    if isinstance(evidence, dict):
        occurrences = evidence.get("occurrences")
        if isinstance(occurrences, list):
            for entry in occurrences:
                if not isinstance(entry, dict):
                    continue
                location = entry.get("location")
                file_value = location.strip() if isinstance(location, str) and location.strip() else None
                line_value = _coerce_line(entry.get("line"))
                if file_value or line_value is not None:
                    found.append(
                        Occurrence(file=file_value, line=line_value, source="evidence.occurrences")
                    )

    from_properties = _properties_occurrence(component)
    if from_properties is not None:
        found.append(from_properties)

    return found


def _related_asset_refs(crypto: dict) -> list[str]:
    """Return bom-ref targets named in CycloneDX 1.7 ``relatedCryptographicAssets``."""
    refs: list[str] = []
    for section_key in (
        "algorithmProperties",
        "certificateProperties",
        "relatedCryptoMaterialProperties",
        "protocolProperties",
    ):
        section = crypto.get(section_key)
        if not isinstance(section, dict):
            continue
        related = section.get("relatedCryptographicAssets")
        if not isinstance(related, list):
            continue
        for entry in related:
            if not isinstance(entry, dict):
                continue
            ref = entry.get("ref")
            if isinstance(ref, str) and ref.strip():
                refs.append(ref.strip())
    return refs


def _has_family(names: list[str]) -> bool:
    return any(families(normalize_tokens(value)) for value in names)


def extract_names(
    component: dict,
    by_ref: dict[str, dict] | None = None,
    *,
    _visited: frozenset[str] = frozenset(),
) -> list[str]:
    """Return every string that could identify the algorithm.

    Includes the component name, the OID's canonical name, the algorithm's
    parameter set identifier, primitive, curve, ``ellipticCurve`` and
    ``algorithmFamily``, the related-crypto-material type, the protocol type
    and version, a short component version, and the names of components linked
    via ``relatedCryptographicAssets`` when the component itself names no
    algorithm family.
    """
    names: list[str] = []

    name = component.get("name")
    if isinstance(name, str) and name.strip():
        names.append(name.strip())

    crypto = component.get("cryptoProperties")
    if isinstance(crypto, dict):
        oid = crypto.get("oid")
        if isinstance(oid, str):
            mapped = OID_ALGORITHMS.get(oid.strip())
            if mapped:
                names.append(mapped)

        algorithm = crypto.get("algorithmProperties")
        if isinstance(algorithm, dict):
            param = algorithm.get("parameterSetIdentifier")
            param_str = param.strip() if isinstance(param, str) and param.strip() else None
            primitive = algorithm.get("primitive")
            if isinstance(primitive, str) and primitive.strip():
                names.append(primitive.strip())
            if param_str:
                names.append(param_str)

            curve_values: list[str] = []
            for key in ("curve", "ellipticCurve"):
                value = algorithm.get(key)
                if isinstance(value, str) and value.strip():
                    curve_values.append(value.strip())

            family = algorithm.get("algorithmFamily")
            family_str = family.strip() if isinstance(family, str) and family.strip() else None

            # Use algorithmFamily only when the component name and OID do not
            # already identify a family, so a bare family string cannot weaken a
            # more specific variant (e.g. ML-KEM-512 vs ML-KEM-768 or SHA-512 vs
            # SHA-2). When used, qualify it with any curve or parameter set on
            # the same object so parameter checks still apply.
            if family_str and not _has_family(names):
                if curve_values:
                    for curve_val in curve_values:
                        names.append(f"{family_str}-{curve_val}")
                elif param_str:
                    names.append(f"{family_str}-{param_str}")
                else:
                    names.append(family_str)
            else:
                names.extend(curve_values)

        material = crypto.get("relatedCryptoMaterialProperties")
        if isinstance(material, dict):
            value = material.get("type")
            if isinstance(value, str) and value.strip():
                names.append(value.strip())

        protocol = crypto.get("protocolProperties")
        if isinstance(protocol, dict):
            for key in ("type", "version"):
                value = protocol.get(key)
                if isinstance(value, str) and value.strip():
                    names.append(value.strip())

        if by_ref and not _has_family(names):
            own_ref = component.get("bom-ref")
            next_visited = _visited | ({own_ref} if isinstance(own_ref, str) else set())
            for target_ref in _related_asset_refs(crypto):
                if target_ref in next_visited:
                    continue
                target = by_ref.get(target_ref)
                if target is None:
                    continue
                for target_name in extract_names(target, by_ref, _visited=next_visited):
                    if target_name not in names:
                        names.append(target_name)

    version = component.get("version")
    if isinstance(version, str) and version.strip() and len(version.strip()) < 24:
        names.append(version.strip())

    return names


def is_crypto_component(component: dict) -> bool:
    """Report whether a component is a cryptographic asset.

    ``type == "cryptographic-asset"``, or any component carrying
    ``cryptoProperties``.
    """
    if component.get("type") == CRYPTO_COMPONENT_TYPE:
        return True
    return isinstance(component.get("cryptoProperties"), dict)


def is_dependency_component(component: dict) -> bool:
    """Report whether a component describes a dependency.

    A ``library`` or ``framework`` component with no ``cryptoProperties``.
    """
    if isinstance(component.get("cryptoProperties"), dict):
        return False
    return component.get("type") in DEPENDENCY_COMPONENT_TYPES


def parse_cbom(raw: str | bytes | dict) -> tuple[dict, list[ReportedAsset], str | None]:
    """Parse a CBOM document.

    Returns ``(bom, assets, parse_error)``. A parse error yields an empty BOM
    and no assets rather than raising, so that one broken file does not abort a
    whole scoring run.
    """
    if isinstance(raw, (str, bytes)):
        try:
            document = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            return {}, [], f"invalid JSON: {exc}"
    else:
        document = raw

    bom = unwrap_bom(document)
    if not bom:
        return {}, [], "document contains no BOM object"

    components = list(iter_components(bom))
    by_ref: dict[str, dict] = {}
    for component in components:
        ref = component.get("bom-ref")
        if isinstance(ref, str) and ref.strip():
            by_ref[ref.strip()] = component

    assets: list[ReportedAsset] = []
    for index, component in enumerate(components):
        dependency = is_dependency_component(component)
        if not dependency and not is_crypto_component(component):
            continue
        crypto = component.get("cryptoProperties")
        asset_type = None
        oid = None
        if isinstance(crypto, dict):
            raw_type = crypto.get("assetType")
            if isinstance(raw_type, str):
                asset_type = raw_type.strip()
            raw_oid = crypto.get("oid")
            if isinstance(raw_oid, str):
                oid = raw_oid.strip()
        assets.append(
            ReportedAsset(
                names=extract_names(component, by_ref),
                asset_type=asset_type,
                oid=oid,
                occurrences=extract_occurrences(component),
                index=index,
                is_dependency=dependency,
            )
        )

    return bom, assets, None
