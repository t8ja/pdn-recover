#!/usr/bin/env python3
"""
pdn_recover.py (v10) — Standalone Paint.NET (.pdn) Forensic Recovery & Binary Repair Tool
Supports single files and batch directories, triple-engine blend mode extraction,
and self-contained Paint.NET v3.5.11+ NRBF synthesis.

Bake your reference schema once (zero manual editing):
    conda run -n pdn-recover python pdn_recover.py --bake-in-place ref_3511.pdn

Then run completely standalone (no --ref needed):
    conda run -n pdn-recover python pdn_recover.py <file_or_dir> [--pdn-only]
"""

from __future__ import annotations

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import io
import json
import math
import mmap
import os
from pathlib import Path
import re
import struct
import sys
import tempfile
from typing import Any
import zipfile
import zlib

from lxml import etree
import numpy as np
from PIL import Image
from rich.console import Console
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table

try:
    import pypdn

    HAS_PYPDN = True
except ImportError:
    pypdn = None  # type: ignore[assignment]
    HAS_PYPDN = False

console = Console()

PDN_MAGIC = b"PDN3"
GZIP_MAGIC = b"\x1f\x8b\x08"
NRBF_HEADER_SIG = b"\x00\x01\x00\x00\x00\xff\xff\xff\xff\x01\x00\x00\x00\x00\x00\x00\x00"
NRBF_HEADER_SHORT = b"\x00\x01\x00\x00\x00\xff\xff\xff\xff"
DEFAULT_CHUNK_SIZE = 65536
HW_THREADS = os.cpu_count() or 12

# === BEGIN EMBEDDED_3511_TEMPLATE ===
EMBEDDED_3511_TEMPLATE: dict[str, Any] | None = {
    "body_prefix_hex": "0001",
    "chunk_size": 262144,
    "full_body_gzipped": False,
    "nrbf_zlib_b64": (
        "eNrlV+tOG0cU3sXetRdMY5Km11RyHJK0gRjwBYNUV7LNJaiQ0HBpI4TosDvgCetdd3aX1vnTvkNf"
        "sapUqVKlvgCdby/2muBCUPsLWz67c2bmO3Nuc44lWZKkM/HBE5/MiCCbm4RZ7pLtPqduYYm4ZDq3"
        "S7nDbKtWKlTm5grlxWq1UCyVy9XpXNMzXY/TmkU9lxNzOrfpHZpM/5p2t+0TatUszzQzCYG6ttV1"
        "XNruY5ULs/heDnFYrZKKXpmfWyyV6ezCooLTvj9wSFv32tRyU2JilDlLzOnYDjVUk3SFMOVHZrgt"
        "tUXZccvVHHJKjW+Z28p4DuUb1CVQcSIaGGKwJs7pSElJSiQT8t24oHUArjPHhZ3S6fcCnQqhSsVw"
        "2LRNk+qu4DiFrQ7VGTHZG2oUnpM23SWmR/sLYJnf5Qv2rVKLcqYXhBX8LeIU/Pvi3l64dMvlzDqe"
        "zrUd3eYmO/wPzLo//X+C7+/tw2aSJswq5YTa34mhpoCjgsB1CuYutjdm1A7hwsnZOuekC+bUAYOn"
        "bsUYjjD07dj4NDh4UhkSMYEfQTVElaYJ4vPED5ukcy72z3GwQV7bXDyYhUfDY6ahHbykpwxLJB8y"
        "nYZrkVg/3JGkX/eEdtDzGiECy6RfUmK8sMxu5hlxWpvcPmUG5emm3YZNuNK0PctNCus7qr/bSYXn"
        "lRIJSVUk+SK5TeLQNcuhlsNcdkqB3LQNGqE/uXxLJD9QVtJGQcZgOrxkQMYFAScFNSQ5nEv8diNi"
        "Pvm3uFtvhqpImsQJ7SqnUEeW1Vu4iyfpT+yo4JLjkpoV46UvMc4xo5YvzVbyOVNA5ecW8jm326G1"
        "fDGf83fX8jurK51D6xtv+2R3Z+3Zqzfrr3e8je3lej4385X8lzAqDKveHhBRVkWiSTN9EcXF+VBE"
        "MZJQ6kmoH9drPtqfEdrdAbSK+oEYV2NoC8UQrXfeSg/tVR2fZZAA9Y8I9aMB1Hn14/OopaujZrUo"
        "tT4B+VSQ8ZHk6JBr5ZL0RipmDvQgg9esIzuRC0FWTfsQ1xEBTqHZX6Hdg3xk8zvcDdeVM5GJlEUk"
        "afC1BhdpsGh2PJq8D5IHeQAyCWkPzzcxTZvToU1M+WpNjAKbfxhHbTC3TTp+icLVPtrhdodyl4nb"
        "1/H4EdFp1p+c6nckYwHDb0gywXvQloQr+xBJaJd8OkTeVOx9s7cHOXgnvmMrOAbsIafT99+qrFMX"
        "APi18BHIYyleqj8HCELOj70vQJ4MLJjCgeG5S/2LYqG2DyxR68bbB1s2d0PXpPTAEXJiCEhsbVqd"
        "hvjRnyEWUXDvgpjsdQK+yKBdUPwmIR21BgqqtfY0LE7+D+Hkx1Uhzn0QcWfi3MmIOxvjKrDfu/kO"
        "21KH4iYwXnSSj+Jbd0Rn2ggmnKnnNm8TMxz23DUHmY+HeB+BpDg6sWYHGmHVEWXA8GcHonqDtm3e"
        "bZi2fvIw6GTw0IoxV/8iUlNBPFweUUiMJBx9SbedQu8k1M8wp0H0k2MuGhojZXeIztyunExcr3W6"
        "Sd21LI8gFtQSkqJvQ60M71UQmPKZjLT1c3seDOQvokarnnOujFyGg9UFhKXv01xRW+xBSWfZKGM0"
        "FPZslCkaanA2yhANNTQbZYaG2qcgVq8Y31IY30rxX4IUPk6L9cdua76stYiz6f9LSBv0iHJODb+1"
        "lxHD0vpnwb9cWYZR1MGW1R/VQRrheVOVqGWVbk7LKiMy4CMZQVEcNNviELMtg6yExpqoh+xsI3yZ"
        "WI44K+HL2D8+JJkK"
    ),
}
# === END EMBEDDED_3511_TEMPLATE ===

PDN_BLEND_ENUM: dict[int, str] = {
    0: "Normal",
    1: "Multiply",
    2: "Additive",
    3: "ColorBurn",
    4: "ColorDodge",
    5: "Reflect",
    6: "Glow",
    7: "Overlay",
    8: "Difference",
    9: "Negation",
    10: "Lighten",
    11: "Darken",
    12: "Screen",
    13: "Xor",
}
BLEND_NAME_TO_ENUM: dict[str, int] = {v: k for k, v in PDN_BLEND_ENUM.items()}

PDN_TO_ORA_COMPOSITE: dict[str, str] = {
    "Normal": "svg:src-over",
    "Multiply": "svg:multiply",
    "Additive": "svg:plus",
    "ColorBurn": "svg:color-burn",
    "ColorDodge": "svg:color-dodge",
    "Overlay": "svg:overlay",
    "Difference": "svg:difference",
    "Lighten": "svg:lighten",
    "Darken": "svg:darken",
    "Screen": "svg:screen",
    "Reflect": "svg:color-dodge",
    "Glow": "svg:hard-light",
    "Negation": "svg:difference",
    "Xor": "svg:difference",
}
ORA_UNSUPPORTED_MODES = {"Reflect", "Glow", "Negation", "Xor"}


def normalize_blend_mode(raw: Any) -> str | None:
    if raw is None:
        return None
    if isinstance(raw, int):
        return PDN_BLEND_ENUM.get(raw)
    if hasattr(raw, "name") and isinstance(raw.name, str):
        raw = raw.name
    if isinstance(raw, dict):
        if "value__" in raw and isinstance(raw["value__"], int):
            return PDN_BLEND_ENUM.get(raw["value__"])
        cls = raw.get("_class", "")
        if isinstance(cls, str) and cls:
            raw = cls
    s = str(raw).strip()
    if not s:
        return None
    m = re.search(r"([A-Za-z]+)BlendOp", s)
    if m:
        cand = m.group(1).lower()
        for valid in PDN_BLEND_ENUM.values():
            if valid.lower() == cand:
                return valid
    for valid in PDN_BLEND_ENUM.values():
        if valid.lower() == s.lower() or s.lower().endswith("." + valid.lower()):
            return valid
    return None


# =============================================================================
# Fault-Tolerant MS-NRBF Reader with Full Record Metadata Tracking
# =============================================================================

@dataclass
class ClassSchema:
    name: str
    member_names: list[str]
    binary_types: list[int]
    add_info: list[Any]
    lib_id: int | None = None


@dataclass
class _MemberRef:
    id_ref: int


@dataclass
class _TypedPrim:
    ptype: int
    value: Any


@dataclass
class _RecordMeta:
    kind: str
    schema: ClassSchema | None = None
    extra: Any = None


@dataclass
class ReferenceTemplate:
    source_path: Path
    raw_xml_bytes: bytes
    body_prefix: bytes
    full_body_gzipped: bool
    raw_nrbf_bytes: bytes
    chunk_size: int
    width: int
    height: int
    memblock_count: int
    libraries: dict[int, str]
    schemas_by_name: dict[str, ClassSchema]
    objects: dict[int, Any]
    object_meta: dict[int, _RecordMeta]
    root_id: int
    blend_op_lib_id: int | None
    doc_obj: dict[str, Any]
    layer_props_template: dict[str, Any]


class NRBFReader:
    def __init__(self, buf: bytes | mmap.mmap, start_offset: int) -> None:
        self.buf = buf
        self.start = start_offset
        self.pos = start_offset
        self.end = len(buf)
        self.schemas: dict[int, ClassSchema] = {}
        self.objects: dict[int, Any] = {}
        self.object_meta: dict[int, _RecordMeta] = {}
        self.libraries: dict[int, str] = {}
        self.root_id: int = -1
        self.message_end_offset: int = -1
        self.ok: bool = False
        self.error: str = ""
        self.error_offset: int = -1

    def _read(self, n: int) -> bytes:
        if self.pos + n > self.end:
            raise EOFError(f"Unexpected EOF at 0x{self.pos:X} (needed {n}B)")
        out = bytes(self.buf[self.pos : self.pos + n])
        self.pos += n
        return out

    def _u8(self) -> int:
        if self.pos >= self.end:
            raise EOFError(f"Unexpected EOF at 0x{self.pos:X}")
        v = self.buf[self.pos]
        self.pos += 1
        return v

    def _i32(self) -> int:
        return struct.unpack("<i", self._read(4))[0]

    def _read_7bit_int(self) -> int:
        val = 0
        shift = 0
        for _ in range(5):
            b = self._u8()
            val |= (b & 0x7F) << shift
            if not (b & 0x80):
                return val
            shift += 7
        raise ValueError(f"Malformed 7-bit length at 0x{self.pos:X}")

    def _read_lpstring(self) -> str:
        length = self._read_7bit_int()
        if length < 0 or self.pos + length > self.end:
            raise ValueError(f"Invalid LPString length {length} at 0x{self.pos:X}")
        return self._read(length).decode("utf-8", errors="replace")

    def _read_primitive(self, ptype: int) -> Any:
        if ptype == 1:
            return self._u8() != 0
        if ptype == 2:
            return self._u8()
        if ptype == 3:
            b0 = self._u8()
            if b0 < 0x80:
                return chr(b0)
            if (b0 & 0xE0) == 0xC0:
                return bytes([b0, self._u8()]).decode("utf-8", errors="replace")
            if (b0 & 0xF0) == 0xE0:
                return (bytes([b0]) + self._read(2)).decode("utf-8", errors="replace")
            return (bytes([b0]) + self._read(3)).decode("utf-8", errors="replace")
        if ptype == 5:
            return self._read_lpstring()
        if ptype == 6:
            return struct.unpack("<d", self._read(8))[0]
        if ptype == 7:
            return struct.unpack("<h", self._read(2))[0]
        if ptype == 8:
            return struct.unpack("<i", self._read(4))[0]
        if ptype == 9:
            return struct.unpack("<q", self._read(8))[0]
        if ptype == 10:
            return struct.unpack("<b", self._read(1))[0]
        if ptype == 11:
            return struct.unpack("<f", self._read(4))[0]
        if ptype == 12:
            return struct.unpack("<q", self._read(8))[0]
        if ptype == 13:
            return struct.unpack("<Q", self._read(8))[0]
        if ptype == 14:
            return struct.unpack("<H", self._read(2))[0]
        if ptype == 15:
            return struct.unpack("<I", self._read(4))[0]
        if ptype == 16:
            return struct.unpack("<Q", self._read(8))[0]
        if ptype == 17:
            return None
        if ptype == 18:
            return self._read_lpstring()
        raise ValueError(f"Unknown NRBF PrimitiveTypeEnum {ptype} at 0x{self.pos:X}")

    def _read_type_additional_info(self, bt: int) -> Any:
        if bt in (0, 7):
            return self._u8()
        if bt == 3:
            return self._read_lpstring()
        if bt == 4:
            return (self._read_lpstring(), self._i32())
        return None

    def _read_class_values(self, obj_id: int, schema: ClassSchema) -> dict[str, Any]:
        obj: dict[str, Any] = {"_id": obj_id, "_class": schema.name}
        self.objects[obj_id] = obj
        self.object_meta[obj_id] = _RecordMeta("class", schema=schema)
        for mname, bt, ainfo in zip(schema.member_names, schema.binary_types, schema.add_info):
            if bt == 0:
                obj[mname] = self._read_primitive(ainfo)
            else:
                obj[mname] = self._read_value_record()
        return obj

    def _read_class_with_types(self, has_library_id: bool, has_types: bool = True) -> dict[str, Any]:
        obj_id = self._i32()
        cname = self._read_lpstring()
        mcount = self._i32()
        if mcount < 0 or mcount > 4096:
            raise ValueError(f"Implausible member count {mcount} for {cname} at 0x{self.pos:X}")
        mnames = [self._read_lpstring() for _ in range(mcount)]
        if has_types:
            btypes = [self._u8() for _ in range(mcount)]
            ainfos = [self._read_type_additional_info(bt) for bt in btypes]
        else:
            btypes = [2] * mcount
            ainfos = [None] * mcount
        lib_id = self._i32() if has_library_id else None
        schema = ClassSchema(cname, mnames, btypes, ainfos, lib_id)
        self.schemas[obj_id] = schema
        return self._read_class_values(obj_id, schema)

    def _read_array_elements(self, count: int) -> list[Any]:
        items: list[Any] = []
        while len(items) < count:
            rec_pos = self.pos
            rtype = self._u8()
            if rtype == 0x0A:
                items.append(None)
            elif rtype == 0x0D:
                items.extend([None] * self._u8())
            elif rtype == 0x0E:
                n = self._i32()
                if n < 0 or n > count - len(items):
                    raise ValueError(f"Bad ObjectNullMultiple {n} at 0x{rec_pos:X}")
                items.extend([None] * n)
            elif rtype == 0x0C:
                lid = self._i32()
                self.libraries[lid] = self._read_lpstring()
            else:
                self.pos = rec_pos
                items.append(self._read_value_record())
        return items

    def _read_value_record(self) -> Any:
        while True:
            rec_pos = self.pos
            rtype = self._u8()
            if rtype == 0x0C:
                lid = self._i32()
                self.libraries[lid] = self._read_lpstring()
                continue
            if rtype == 0x01:
                obj_id = self._i32()
                meta_id = self._i32()
                if meta_id not in self.schemas:
                    raise KeyError(f"Missing ClassSchema id {meta_id} at 0x{rec_pos:X}")
                return self._read_class_values(obj_id, self.schemas[meta_id])
            if rtype == 0x02:
                return self._read_class_with_types(has_library_id=False, has_types=False)
            if rtype == 0x03:
                return self._read_class_with_types(has_library_id=True, has_types=False)
            if rtype == 0x04:
                return self._read_class_with_types(has_library_id=False, has_types=True)
            if rtype == 0x05:
                return self._read_class_with_types(has_library_id=True, has_types=True)
            if rtype == 0x06:
                obj_id = self._i32()
                val = self._read_lpstring()
                self.objects[obj_id] = val
                self.object_meta[obj_id] = _RecordMeta("string")
                return val
            if rtype == 0x07:
                obj_id = self._i32()
                arr_type = self._u8()
                rank = self._i32()
                if rank < 1 or rank > 32:
                    raise ValueError(f"Invalid BinaryArray rank {rank} at 0x{rec_pos:X}")
                lengths = [self._i32() for _ in range(rank)]
                lower_bounds = [self._i32() for _ in range(rank)] if arr_type in (3, 4, 5) else None
                bt = self._u8()
                ainfo = self._read_type_additional_info(bt)
                total = math.prod(lengths)
                if total < 0 or total > 64 * 1024 * 1024:
                    raise ValueError(f"Implausible BinaryArray size {total} at 0x{rec_pos:X}")
                vals = (
                    [self._read_primitive(ainfo) for _ in range(total)]
                    if bt == 0
                    else self._read_array_elements(total)
                )
                self.objects[obj_id] = vals
                self.object_meta[obj_id] = _RecordMeta("bin_arr", extra=(arr_type, lengths, lower_bounds, bt, ainfo))
                return vals
            if rtype == 0x08:
                pt = self._u8()
                return _TypedPrim(pt, self._read_primitive(pt))
            if rtype == 0x09:
                return _MemberRef(self._i32())
            if rtype == 0x0A:
                return None
            if rtype == 0x0F:
                obj_id = self._i32()
                length = self._i32()
                pt = self._u8()
                if length < 0 or length > 64 * 1024 * 1024:
                    raise ValueError(f"Implausible ArraySinglePrimitive length {length} at 0x{rec_pos:X}")
                if pt == 2:
                    data = self._read(length)
                    self.objects[obj_id] = data
                    self.object_meta[obj_id] = _RecordMeta("arr_prim", extra=pt)
                    return data
                vals = [self._read_primitive(pt) for _ in range(length)]
                self.objects[obj_id] = vals
                self.object_meta[obj_id] = _RecordMeta("arr_prim", extra=pt)
                return vals
            if rtype == 0x10:
                obj_id = self._i32()
                length = self._i32()
                if length < 0 or length > 1024 * 1024:
                    raise ValueError(f"Implausible ArraySingleObject length {length} at 0x{rec_pos:X}")
                vals = self._read_array_elements(length)
                self.objects[obj_id] = vals
                self.object_meta[obj_id] = _RecordMeta("arr_obj")
                return vals
            if rtype == 0x11:
                obj_id = self._i32()
                length = self._i32()
                if length < 0 or length > 1024 * 1024:
                    raise ValueError(f"Implausible ArraySingleString length {length} at 0x{rec_pos:X}")
                vals = self._read_array_elements(length)
                self.objects[obj_id] = vals
                self.object_meta[obj_id] = _RecordMeta("arr_str")
                return vals
            raise ValueError(f"Unexpected NRBF record type 0x{rtype:02X} at 0x{rec_pos:X}")

    def parse(self) -> bool:
        try:
            rtype = self._u8()
            if rtype != 0x00:
                raise ValueError(f"Expected SerializedStreamHeader (0x00), got 0x{rtype:02X}")
            self.root_id = self._i32()
            _ = self._i32()
            _ = self._i32()
            _ = self._i32()

            while self.pos < self.end:
                rec_pos = self.pos
                rt = self._u8()
                if rt == 0x0B:
                    self.message_end_offset = self.pos
                    self.ok = True
                    return True
                self.pos = rec_pos
                self._read_value_record()

            raise EOFError("Reached EOF before NRBF MessageEnd (0x0B)")
        except Exception as exc:
            self.error = str(exc)
            self.error_offset = self.pos
            self.ok = False
            return False

    def resolve(self, val: Any) -> Any:
        seen: set[int] = set()
        while isinstance(val, _MemberRef):
            if val.id_ref in seen:
                return None
            seen.add(val.id_ref)
            val = self.objects.get(val.id_ref)
        if isinstance(val, _TypedPrim):
            return val.value
        return val

    def _collect_blend_candidates(self, obj: Any, out: dict[str, str], depth: int = 0) -> None:
        if depth > 4 or obj is None:
            return
        obj = self.resolve(obj)
        if not isinstance(obj, dict):
            return

        cls_name = str(obj.get("_class", ""))
        if "BlendOp" in cls_name:
            m = normalize_blend_mode(obj)
            if m:
                out["blendOp"] = m
            return
        if "LayerBlendMode" in cls_name:
            m = normalize_blend_mode(obj)
            if m:
                out["blendMode"] = m
            return

        for key, raw_val in obj.items():
            if key.startswith("_") or key in ("surface", "Layer+properties"):
                continue
            k_low = key.lower()
            resolved = self.resolve(raw_val)
            if "blendop" in k_low:
                m = normalize_blend_mode(resolved)
                if m:
                    out["blendOp"] = m
            elif "blendmode" in k_low:
                m = normalize_blend_mode(resolved)
                if m:
                    out["blendMode"] = m
            elif "prop" in k_low or "blend" in k_low:
                self._collect_blend_candidates(resolved, out, depth + 1)

    def _resolve_layer_blend(self, lobj: dict[str, Any]) -> tuple[str | None, dict[str, str]]:
        cands: dict[str, str] = {}
        self._collect_blend_candidates(lobj, cands)
        bm = cands.get("blendMode")
        bo = cands.get("blendOp")
        if bo and bo != "Normal":
            return bo, cands
        if bm and bm != "Normal":
            return bm, cands
        return bo or bm, cands

    def extract_document_info(self) -> tuple[int, int, list[dict[str, Any]], list[int]]:
        width = 0
        height = 0
        layers_info: list[dict[str, Any]] = []
        deferred_mb_lengths: list[int] = []

        for obj in self.objects.values():
            if isinstance(obj, dict) and obj.get("_class") == "PaintDotNet.MemoryBlock":
                length64 = obj.get("length64", 0)
                has_parent = bool(obj.get("hasParent", False))
                is_deferred = bool(obj.get("deferred", True))
                if isinstance(length64, int) and length64 > 0 and not has_parent and is_deferred:
                    deferred_mb_lengths.append(length64)

        doc = self.objects.get(self.root_id)
        if isinstance(doc, dict) and doc.get("_class") == "PaintDotNet.Document":
            width = int(doc.get("width", 0) or 0)
            height = int(doc.get("height", 0) or 0)

        layer_objs: list[dict[str, Any]] = []
        if isinstance(doc, dict):
            layer_list = self.resolve(doc.get("layers"))
            if isinstance(layer_list, dict):
                items = (
                    self.resolve(layer_list.get("_items"))
                    or self.resolve(layer_list.get("ArrayList+_items"))
                )
                declared_size = layer_list.get("_size", layer_list.get("ArrayList+_size"))
                if isinstance(items, list):
                    limit = int(declared_size) if isinstance(declared_size, int) and declared_size >= 0 else len(items)
                    for entry in items[:limit]:
                        resolved = self.resolve(entry)
                        if isinstance(resolved, dict) and resolved.get("_class") == "PaintDotNet.BitmapLayer":
                            layer_objs.append(resolved)

        if not layer_objs:
            for obj in self.objects.values():
                if isinstance(obj, dict) and obj.get("_class") == "PaintDotNet.BitmapLayer":
                    layer_objs.append(obj)

        for idx, lobj in enumerate(layer_objs):
            if width == 0:
                width = int(lobj.get("Layer+width", lobj.get("width", 0)) or 0)
            if height == 0:
                height = int(lobj.get("Layer+height", lobj.get("height", 0)) or 0)

            base_props = self.resolve(lobj.get("Layer+properties"))
            name = f"Layer {idx}"
            visible = True
            opacity = 255
            is_bg = idx == 0

            if isinstance(base_props, dict):
                raw_name = self.resolve(base_props.get("name"))
                if isinstance(raw_name, str) and raw_name:
                    name = raw_name
                if "visible" in base_props:
                    visible = bool(base_props["visible"])
                if "opacity" in base_props and isinstance(base_props["opacity"], int):
                    opacity = max(0, min(255, base_props["opacity"]))
                if "isBackground" in base_props:
                    is_bg = bool(base_props["isBackground"])

            blend_mode, raw_blend_fields = self._resolve_layer_blend(lobj)
            layers_info.append(
                {
                    "index": idx,
                    "name": name,
                    "visible": visible,
                    "opacity": opacity,
                    "is_background": is_bg,
                    "blend_mode": blend_mode,
                    "raw_blend_fields": raw_blend_fields,
                }
            )

        return width, height, layers_info, deferred_mb_lengths


# =============================================================================
# Engine C: Raw Binary NRBF Blend-Mode Carver (Corrupt-NRBF Safe)
# =============================================================================

def carve_blend_modes_binary(nrbf_bytes: bytes) -> list[str]:
    if not nrbf_bytes:
        return []

    blend_id_to_mode: dict[int, str] = {}
    blend_defs_in_order: list[tuple[int, str]] = []
    for m in re.finditer(
        rb"\x05(.{4})[\x20-\x45]PaintDotNet\.UserBlendOps\+([A-Za-z]+)BlendOp",
        nrbf_bytes,
        re.DOTALL,
    ):
        oid = struct.unpack("<i", m.group(1))[0]
        mode = normalize_blend_mode(m.group(2).decode("ascii", errors="ignore") + "BlendOp")
        if mode:
            blend_id_to_mode[oid] = mode
            blend_defs_in_order.append((m.start(), mode))

    for meta_id, mode in list(blend_id_to_mode.items()):
        meta_b = struct.pack("<i", meta_id)
        pos = 0
        while True:
            idx = nrbf_bytes.find(meta_b, pos)
            if idx == -1:
                break
            if idx >= 5 and nrbf_bytes[idx - 5] == 0x01:
                oid = struct.unpack_from("<i", nrbf_bytes, idx - 4)[0]
                if 1 <= oid <= 5_000_000:
                    blend_id_to_mode[oid] = mode
            pos = idx + 1

    prop_hits: list[tuple[int, str]] = []
    blp_marker = b"PaintDotNet.BitmapLayer+BitmapLayerProperties"
    blp_str_pos = nrbf_bytes.find(blp_marker)

    def _read_blend_val_at(offset: int) -> str | None:
        if offset >= len(nrbf_bytes):
            return None
        rt = nrbf_bytes[offset]
        if rt == 0x09 and offset + 5 <= len(nrbf_bytes):
            ref_id = struct.unpack_from("<i", nrbf_bytes, offset + 1)[0]
            return blend_id_to_mode.get(ref_id)
        if rt == 0x01 and offset + 9 <= len(nrbf_bytes):
            meta_id = struct.unpack_from("<i", nrbf_bytes, offset + 5)[0]
            return blend_id_to_mode.get(meta_id)
        if rt == 0x05 and offset + 64 <= len(nrbf_bytes):
            m = re.match(
                rb"\x05.{4}[\x20-\x45]PaintDotNet\.UserBlendOps\+([A-Za-z]+)BlendOp",
                nrbf_bytes[offset : offset + 80],
                re.DOTALL,
            )
            if m:
                return normalize_blend_mode(m.group(1).decode("ascii", errors="ignore") + "BlendOp")
        return None

    if blp_str_pos >= 6 and nrbf_bytes[blp_str_pos - 6] == 0x05:
        prop_meta_id = struct.unpack_from("<i", nrbf_bytes, blp_str_pos - 5)[0]
        ubop_pos = nrbf_bytes.find(b"PaintDotNet.UserBlendOp", blp_str_pos, blp_str_pos + 256)
        if ubop_pos != -1:
            scan_base = ubop_pos + len(b"PaintDotNet.UserBlendOp") + 4
            for delta in range(0, 32):
                cand = _read_blend_val_at(scan_base + delta)
                if cand:
                    prop_hits.append((blp_str_pos - 6, cand))
                    break

        pm_bytes = struct.pack("<i", prop_meta_id)
        pos = blp_str_pos + len(blp_marker)
        while True:
            idx = nrbf_bytes.find(pm_bytes, pos)
            if idx == -1:
                break
            if idx >= 5 and nrbf_bytes[idx - 5] == 0x01:
                cand = _read_blend_val_at(idx + 4)
                if cand:
                    prop_hits.append((idx - 5, cand))
            pos = idx + 1

    if prop_hits:
        prop_hits.sort(key=lambda x: x[0])
        return [m for _, m in prop_hits]

    all_op_hits: list[tuple[int, str]] = list(blend_defs_in_order)
    for meta_id, mode in list(blend_id_to_mode.items()):
        meta_b = struct.pack("<i", meta_id)
        pos = 0
        while True:
            idx = nrbf_bytes.find(meta_b, pos)
            if idx == -1:
                break
            if idx >= 5 and nrbf_bytes[idx - 5] == 0x01:
                all_op_hits.append((idx - 5, mode))
            pos = idx + 1
    if all_op_hits:
        all_op_hits.sort(key=lambda x: x[0])
        return [m for _, m in all_op_hits]

    return []


# =============================================================================
# Deep-Cloning MS-NRBF Synthesizer & Embedded Template Baking
# =============================================================================

def _encode_7bit_int(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _lpstr(s: str) -> bytes:
    raw = s.encode("utf-8")
    return _encode_7bit_int(len(raw)) + raw


def _pack_primitive(ptype: int, val: Any) -> bytes:
    if ptype == 1:
        return bytes([1 if val else 0])
    if ptype == 2:
        return bytes([int(val) & 0xFF])
    if ptype == 3:
        return str(val)[0].encode("utf-8") if val else b"\x00"
    if ptype == 5:
        return _lpstr(str(val))
    if ptype == 6:
        return struct.pack("<d", float(val))
    if ptype == 7:
        return struct.pack("<h", int(val))
    if ptype == 8:
        return struct.pack("<i", int(val))
    if ptype == 9:
        return struct.pack("<q", int(val))
    if ptype == 10:
        return struct.pack("<b", int(val))
    if ptype == 11:
        return struct.pack("<f", float(val))
    if ptype == 12:
        return struct.pack("<q", int(val))
    if ptype == 13:
        return struct.pack("<Q", int(val))
    if ptype == 14:
        return struct.pack("<H", int(val))
    if ptype == 15:
        return struct.pack("<I", int(val))
    if ptype == 16:
        return struct.pack("<Q", int(val))
    if ptype == 18:
        return _lpstr(str(val))
    return b"\x00"


def build_template_from_nrbf(
    raw_nrbf_bytes: bytes,
    body_prefix: bytes,
    chunk_size: int,
    full_body_gzipped: bool = False,
    source_path: Path = Path("<embedded-3.5.11>"),
    raw_xml_bytes: bytes = b"",
    xml_width: int = 0,
    xml_height: int = 0,
) -> ReferenceTemplate:
    reader = NRBFReader(raw_nrbf_bytes, 0)
    if not reader.parse():
        raise ValueError(f"Template NRBF failed at 0x{reader.error_offset:X}: {reader.error}")

    by_name: dict[str, ClassSchema] = {}
    blend_lib: int | None = None
    for sc in reader.schemas.values():
        if sc.name not in by_name:
            by_name[sc.name] = sc
        if "UserBlendOps+" in sc.name and sc.lib_id is not None:
            blend_lib = sc.lib_id

    if blend_lib is None and "PaintDotNet.BitmapLayer+BitmapLayerProperties" in by_name:
        for bt, ai in zip(
            by_name["PaintDotNet.BitmapLayer+BitmapLayerProperties"].binary_types,
            by_name["PaintDotNet.BitmapLayer+BitmapLayerProperties"].add_info,
        ):
            if bt == 4 and isinstance(ai, tuple) and "BlendOp" in ai[0]:
                blend_lib = ai[1]
                break
    if blend_lib is None and "PaintDotNet.Surface" in by_name:
        blend_lib = by_name["PaintDotNet.Surface"].lib_id

    doc_obj = reader.objects.get(reader.root_id)
    if not isinstance(doc_obj, dict):
        raise ValueError("Template root object is not a PaintDotNet.Document.")

    layer_props_tpl: dict[str, Any] = {}
    for obj in reader.objects.values():
        if isinstance(obj, dict) and obj.get("_class") == "PaintDotNet.Layer+LayerProperties":
            layer_props_tpl = obj
            break

    w, h, _, mb_lens = reader.extract_document_info()
    return ReferenceTemplate(
        source_path=source_path,
        raw_xml_bytes=raw_xml_bytes,
        body_prefix=body_prefix,
        full_body_gzipped=full_body_gzipped,
        raw_nrbf_bytes=raw_nrbf_bytes,
        chunk_size=chunk_size,
        width=w or xml_width,
        height=h or xml_height,
        memblock_count=max(1, len(mb_lens)),
        libraries=dict(reader.libraries),
        schemas_by_name=by_name,
        objects=dict(reader.objects),
        object_meta=dict(reader.object_meta),
        root_id=reader.root_id,
        blend_op_lib_id=blend_lib,
        doc_obj=doc_obj,
        layer_props_template=layer_props_tpl,
    )


def load_reference_template(ref_path: Path) -> ReferenceTemplate:
    raw = ref_path.read_bytes()
    rep = PDNRecoveryReport(source_path=ref_path, file_size=len(raw))
    parse_or_carve_xml(raw, rep)
    is_gz = raw[rep.body_offset : rep.body_offset + 2] == b"\x1f\x8b"
    body = inflate_full_body_stream(raw[rep.body_offset :]) if is_gz else raw[rep.body_offset :]

    nrbf_off = find_nrbf_start(body, 0)
    body_prefix = b"" if is_gz else bytes(body[:nrbf_off])
    reader = NRBFReader(body, nrbf_off)
    if not reader.parse():
        raise ValueError(f"Reference .pdn NRBF failed at 0x{reader.error_offset:X}: {reader.error}")

    chunk_size = DEFAULT_CHUNK_SIZE
    msg_end = reader.message_end_offset
    if msg_end + 5 <= len(body) and body[msg_end] in (0, 1):
        cand_cs = struct.unpack_from(">I", body, msg_end + 1)[0]
        if 1024 <= cand_cs <= 32 * 1024 * 1024:
            chunk_size = cand_cs

    return build_template_from_nrbf(
        raw_nrbf_bytes=bytes(body[nrbf_off:msg_end]),
        body_prefix=body_prefix,
        chunk_size=chunk_size,
        full_body_gzipped=is_gz,
        source_path=ref_path,
        raw_xml_bytes=rep.xml_bytes,
        xml_width=rep.width,
        xml_height=rep.height,
    )


def load_embedded_template() -> ReferenceTemplate | None:
    if not EMBEDDED_3511_TEMPLATE:
        return None
    raw_nrbf = zlib.decompress(base64.b64decode(EMBEDDED_3511_TEMPLATE["nrbf_zlib_b64"]))
    return build_template_from_nrbf(
        raw_nrbf_bytes=raw_nrbf,
        body_prefix=bytes.fromhex(EMBEDDED_3511_TEMPLATE["body_prefix_hex"]),
        chunk_size=int(EMBEDDED_3511_TEMPLATE["chunk_size"]),
        full_body_gzipped=bool(EMBEDDED_3511_TEMPLATE.get("full_body_gzipped", False)),
        source_path=Path("<embedded-3.5.11>"),
    )


def format_baked_template_block(ref_path: Path) -> str:
    tpl = load_reference_template(ref_path)
    compressed = zlib.compress(tpl.raw_nrbf_bytes, level=9)
    b64 = base64.b64encode(compressed).decode("ascii")
    wrapped = "\n".join(f'        "{b64[i : i + 76]}"' for i in range(0, len(b64), 76))
    return (
        "EMBEDDED_3511_TEMPLATE: dict[str, Any] | None = {\n"
        f'    "body_prefix_hex": "{tpl.body_prefix.hex()}",\n'
        f'    "chunk_size": {tpl.chunk_size},\n'
        f'    "full_body_gzipped": {tpl.full_body_gzipped},\n'
        '    "nrbf_zlib_b64": (\n'
        f"{wrapped}\n"
        "    ),\n"
        "}"
    )


def bake_template_in_place(ref_path: Path) -> None:
    """Embed the pixel-free NRBF template directly into this script file between sentinel markers."""
    script_path = Path(__file__).resolve()
    src = script_path.read_text(encoding="utf-8")
    begin_marker = "# === BEGIN EMBEDDED_3511_TEMPLATE ==="
    end_marker = "# === END EMBEDDED_3511_TEMPLATE ==="

    b_idx = src.find(begin_marker)
    e_idx = src.find(end_marker)
    if b_idx == -1 or e_idx == -1 or e_idx <= b_idx:
        raise RuntimeError(f"Could not find template sentinel markers inside {script_path}.")

    block = format_baked_template_block(ref_path)
    updated = src[: b_idx + len(begin_marker)] + "\n" + block + "\n" + src[e_idx:]

    tmp_path = script_path.with_suffix(".py.tmp")
    tmp_path.write_text(updated, encoding="utf-8")
    tmp_path.replace(script_path)

    tpl = load_reference_template(ref_path)
    comp_size = len(zlib.compress(tpl.raw_nrbf_bytes, level=9))
    console.print(
        Panel(
            f"[green]Embedded pixel-free Paint.NET NRBF template directly into:[/green]\n"
            f"  [bold cyan]{script_path}[/bold cyan]\n"
            f"Source: {ref_path} ({len(tpl.raw_nrbf_bytes):,} B raw NRBF -> {comp_size:,} B compressed)\n"
            f"You no longer need to pass [bold]--ref[/bold] or ship [bold]{ref_path.name}[/bold] in your repo!",
            title="Standalone Template Baked",
        )
    )


def synthesize_nrbf_from_template(
    width: int, height: int, layers: list[LayerRecovery], tpl: ReferenceTemplate
) -> bytes:
    buf = io.BytesIO()
    next_obj_id = 1
    next_inline_id = -1

    def alloc_id() -> int:
        nonlocal next_obj_id
        oid = next_obj_id
        next_obj_id += 1
        return oid

    def alloc_inline_id() -> int:
        nonlocal next_inline_id
        oid = next_inline_id
        next_inline_id -= 1
        return oid

    def write_ref(ref_id: int) -> None:
        buf.write(b"\x09")
        buf.write(struct.pack("<i", ref_id))

    lib_map: dict[int, int] = {}
    doc_id = alloc_id()
    for old_lid in sorted(tpl.libraries.keys()):
        lib_map[old_lid] = alloc_id()

    defined_schemas: dict[str, int] = {}

    def write_class_header(obj_id: int, sc: ClassSchema, is_inline: bool = False) -> None:
        if not is_inline and sc.name in defined_schemas:
            buf.write(b"\x01")
            buf.write(struct.pack("<ii", obj_id, defined_schemas[sc.name]))
            return
        if not is_inline and obj_id > 0:
            defined_schemas[sc.name] = obj_id
        mapped_lib = lib_map[sc.lib_id] if sc.lib_id is not None else None
        buf.write(bytes([0x04 if mapped_lib is None else 0x05]))
        buf.write(struct.pack("<i", obj_id))
        buf.write(_lpstr(sc.name))
        buf.write(struct.pack("<i", len(sc.member_names)))
        for mn in sc.member_names:
            buf.write(_lpstr(mn))
        for bt in sc.binary_types:
            buf.write(bytes([bt]))
        for bt, ai in zip(sc.binary_types, sc.add_info):
            if bt in (0, 7):
                buf.write(bytes([ai]))
            elif bt == 3:
                buf.write(_lpstr(ai))
            elif bt == 4:
                buf.write(_lpstr(ai[0]))
                buf.write(struct.pack("<i", lib_map[ai[1]]))
        if mapped_lib is not None:
            buf.write(struct.pack("<i", mapped_lib))

    clone_queue: list[tuple[int, int]] = []

    def write_cloned_member(val: Any, scope_map: dict[int, int]) -> None:
        if val is None:
            buf.write(b"\x0a")
            return
        if isinstance(val, _MemberRef):
            old_id = val.id_ref
            if old_id not in scope_map:
                new_id = alloc_id()
                scope_map[old_id] = new_id
                clone_queue.append((old_id, new_id))
            write_ref(scope_map[old_id])
            return
        if isinstance(val, _TypedPrim):
            buf.write(b"\x08")
            buf.write(bytes([val.ptype]))
            buf.write(_pack_primitive(val.ptype, val.value))
            return
        if isinstance(val, str):
            buf.write(b"\x06")
            buf.write(struct.pack("<i", alloc_id()))
            buf.write(_lpstr(val))
            return
        if isinstance(val, dict) and "_id" in val:
            old_id = val["_id"]
            meta = tpl.object_meta.get(old_id)
            if meta and meta.schema:
                inline_id = alloc_inline_id() if old_id < 0 else alloc_id()
                write_class_header(inline_id, meta.schema, is_inline=(old_id < 0))
                for mn, bt, ai in zip(meta.schema.member_names, meta.schema.binary_types, meta.schema.add_info):
                    if bt == 0:
                        buf.write(_pack_primitive(ai, val.get(mn)))
                    else:
                        write_cloned_member(val.get(mn), scope_map)
                return
        buf.write(b"\x0a")

    def drain_clone_queue(scope_map: dict[int, int]) -> None:
        while clone_queue:
            old_id, new_id = clone_queue.pop(0)
            obj = tpl.objects.get(old_id)
            meta = tpl.object_meta.get(old_id)
            if meta is None:
                continue
            if meta.kind == "string":
                buf.write(b"\x06")
                buf.write(struct.pack("<i", new_id))
                buf.write(_lpstr(str(obj)))
            elif meta.kind == "class" and meta.schema is not None and isinstance(obj, dict):
                write_class_header(new_id, meta.schema, is_inline=False)
                for mn, bt, ai in zip(meta.schema.member_names, meta.schema.binary_types, meta.schema.add_info):
                    if bt == 0:
                        buf.write(_pack_primitive(ai, obj.get(mn)))
                    else:
                        write_cloned_member(obj.get(mn), scope_map)
            elif meta.kind == "arr_prim":
                pt = meta.extra
                if pt == 2 and isinstance(obj, (bytes, bytearray)):
                    buf.write(b"\x0f")
                    buf.write(struct.pack("<iiB", new_id, len(obj), 2))
                    buf.write(obj)
                elif isinstance(obj, list):
                    buf.write(b"\x0f")
                    buf.write(struct.pack("<iiB", new_id, len(obj), pt))
                    for elem in obj:
                        buf.write(_pack_primitive(pt, elem))
            elif meta.kind == "arr_obj" and isinstance(obj, list):
                buf.write(b"\x10")
                buf.write(struct.pack("<ii", new_id, len(obj)))
                for elem in obj:
                    write_cloned_member(elem, scope_map)
            elif meta.kind == "arr_str" and isinstance(obj, list):
                buf.write(b"\x11")
                buf.write(struct.pack("<ii", new_id, len(obj)))
                for elem in obj:
                    write_cloned_member(elem, scope_map)
            elif meta.kind == "bin_arr" and isinstance(obj, list):
                arr_type, lengths, lower_bounds, bt, ainfo = meta.extra
                buf.write(b"\x07")
                buf.write(struct.pack("<iBi", new_id, arr_type, len(lengths)))
                for l_val in lengths:
                    buf.write(struct.pack("<i", l_val))
                if lower_bounds:
                    for lb in lower_bounds:
                        buf.write(struct.pack("<i", lb))
                buf.write(bytes([bt]))
                if bt in (0, 7):
                    buf.write(bytes([ainfo]))
                elif bt == 3:
                    buf.write(_lpstr(ainfo))
                elif bt == 4:
                    buf.write(_lpstr(ainfo[0]))
                    buf.write(struct.pack("<i", lib_map[ainfo[1]]))
                if bt == 0:
                    for elem in obj:
                        buf.write(_pack_primitive(ainfo, elem))
                else:
                    for elem in obj:
                        write_cloned_member(elem, scope_map)

    layer_list_id = alloc_id()
    items_arr_id = alloc_id()
    layer_ids: list[dict[str, int]] = []
    for _ in layers:
        layer_ids.append(
            {
                "layer": alloc_id(),
                "bmp_props": alloc_id(),
                "blend_op": alloc_id(),
                "base_props": alloc_id(),
                "name_str": alloc_id(),
                "surface": alloc_id(),
                "memblock": alloc_id(),
            }
        )

    buf.write(b"\x00")
    buf.write(struct.pack("<iiii", doc_id, -1, 1, 0))

    for old_lid, lib_name in sorted(tpl.libraries.items()):
        buf.write(b"\x0c")
        buf.write(struct.pack("<i", lib_map[old_lid]))
        buf.write(_lpstr(lib_name))

    doc_scope: dict[int, int] = {tpl.root_id: doc_id}
    doc_sc = tpl.schemas_by_name["PaintDotNet.Document"]
    write_class_header(doc_id, doc_sc, is_inline=False)
    for mn, bt, ai in zip(doc_sc.member_names, doc_sc.binary_types, doc_sc.add_info):
        if mn == "width":
            buf.write(_pack_primitive(ai, width))
        elif mn == "height":
            buf.write(_pack_primitive(ai, height))
        elif mn == "layers":
            write_ref(layer_list_id)
        elif bt == 0:
            buf.write(_pack_primitive(ai, tpl.doc_obj.get(mn, 0)))
        else:
            write_cloned_member(tpl.doc_obj.get(mn), doc_scope)
    drain_clone_queue(doc_scope)

    ll_sc = tpl.schemas_by_name["PaintDotNet.LayerList"]
    write_class_header(layer_list_id, ll_sc, is_inline=False)
    for mn, bt, ai in zip(ll_sc.member_names, ll_sc.binary_types, ll_sc.add_info):
        if mn == "parent":
            write_ref(doc_id)
        elif mn.endswith("_items"):
            write_ref(items_arr_id)
        elif mn.endswith("_size") or mn.endswith("_version"):
            buf.write(_pack_primitive(ai, len(layers)))
        elif bt == 0:
            buf.write(_pack_primitive(ai, 0))
        else:
            buf.write(b"\x0a")

    buf.write(b"\x10")
    buf.write(struct.pack("<ii", items_arr_id, len(layers)))
    for ids in layer_ids:
        write_ref(ids["layer"])

    bl_sc = tpl.schemas_by_name["PaintDotNet.BitmapLayer"]
    blp_sc = tpl.schemas_by_name["PaintDotNet.BitmapLayer+BitmapLayerProperties"]
    lp_sc = tpl.schemas_by_name["PaintDotNet.Layer+LayerProperties"]
    surf_sc = tpl.schemas_by_name["PaintDotNet.Surface"]
    mb_sc = tpl.schemas_by_name["PaintDotNet.MemoryBlock"]
    bm_enum_sc = tpl.schemas_by_name.get(
        "PaintDotNet.LayerBlendMode",
        ClassSchema("PaintDotNet.LayerBlendMode", ["value__"], [0], [8], tpl.blend_op_lib_id),
    )

    stride = width * 4
    total_bytes = width * height * 4

    for idx, (layer, ids) in enumerate(zip(layers, layer_ids)):
        write_class_header(ids["layer"], bl_sc, is_inline=False)
        for mn, bt, ai in zip(bl_sc.member_names, bl_sc.binary_types, bl_sc.add_info):
            if mn in ("properties", "BitmapLayer+properties"):
                write_ref(ids["bmp_props"])
            elif mn == "surface":
                write_ref(ids["surface"])
            elif mn in ("Layer+width", "width"):
                buf.write(_pack_primitive(ai, width))
            elif mn in ("Layer+height", "height"):
                buf.write(_pack_primitive(ai, height))
            elif mn == "Layer+properties":
                write_ref(ids["base_props"])
            elif bt == 0:
                buf.write(_pack_primitive(ai, False if ai == 1 else 0))
            else:
                buf.write(b"\x0a")

        mode_name = layer.blend_mode if layer.blend_mode in BLEND_NAME_TO_ENUM else "Normal"
        mode_enum = BLEND_NAME_TO_ENUM[mode_name]
        write_class_header(ids["bmp_props"], blp_sc, is_inline=False)
        needs_blend_op = False
        for mn, bt, ai in zip(blp_sc.member_names, blp_sc.binary_types, blp_sc.add_info):
            if "blendop" in mn.lower():
                write_ref(ids["blend_op"])
                needs_blend_op = True
            elif "blendmode" in mn.lower():
                if bt == 0:
                    buf.write(_pack_primitive(ai, mode_enum))
                else:
                    write_class_header(alloc_inline_id(), bm_enum_sc, is_inline=True)
                    buf.write(struct.pack("<i", mode_enum))
            elif bt == 0:
                buf.write(_pack_primitive(ai, 0))
            else:
                buf.write(b"\x0a")

        if needs_blend_op:
            blend_cls = f"PaintDotNet.UserBlendOps+{mode_name}BlendOp"
            bop_sc = ClassSchema(blend_cls, [], [], [], tpl.blend_op_lib_id)
            write_class_header(ids["blend_op"], bop_sc, is_inline=False)

        layer_scope: dict[int, int] = {}
        write_class_header(ids["base_props"], lp_sc, is_inline=False)
        for mn, bt, ai in zip(lp_sc.member_names, lp_sc.binary_types, lp_sc.add_info):
            if mn == "name":
                buf.write(b"\x06")
                buf.write(struct.pack("<i", ids["name_str"]))
                buf.write(_lpstr(layer.name or f"Layer {idx}"))
            elif mn == "visible":
                buf.write(_pack_primitive(ai, layer.visible))
            elif mn == "isBackground":
                buf.write(_pack_primitive(ai, layer.is_background))
            elif mn == "opacity":
                buf.write(_pack_primitive(ai, max(0, min(255, layer.opacity))))
            elif bt == 0:
                buf.write(_pack_primitive(ai, tpl.layer_props_template.get(mn, 0)))
            else:
                write_cloned_member(tpl.layer_props_template.get(mn), layer_scope)
        drain_clone_queue(layer_scope)

        write_class_header(ids["surface"], surf_sc, is_inline=False)
        for mn, bt, ai in zip(surf_sc.member_names, surf_sc.binary_types, surf_sc.add_info):
            if mn == "width":
                buf.write(_pack_primitive(ai, width))
            elif mn == "height":
                buf.write(_pack_primitive(ai, height))
            elif mn == "stride":
                buf.write(_pack_primitive(ai, stride))
            elif mn == "scan0":
                write_ref(ids["memblock"])
            elif bt == 0:
                buf.write(_pack_primitive(ai, False if ai == 1 else 0))
            else:
                buf.write(b"\x0a")

        write_class_header(ids["memblock"], mb_sc, is_inline=False)
        for mn, bt, ai in zip(mb_sc.member_names, mb_sc.binary_types, mb_sc.add_info):
            if mn in ("length64", "length"):
                buf.write(_pack_primitive(ai, total_bytes))
            elif mn == "hasParent":
                buf.write(_pack_primitive(ai, False))
            elif mn == "deferred":
                buf.write(_pack_primitive(ai, True))
            elif bt == 0:
                buf.write(_pack_primitive(ai, False if ai == 1 else 0))
            else:
                buf.write(b"\x0a")

    buf.write(b"\x0b")
    return buf.getvalue()


def build_clean_xml_header(width: int, height: int, layer_count: int, composite_arr: np.ndarray) -> bytes:
    img = Image.fromarray(composite_arr, mode="RGBA")
    img.thumbnail((256, 256), Image.Resampling.LANCZOS)
    tbuf = io.BytesIO()
    img.save(tbuf, format="PNG")
    b64_thumb = base64.b64encode(tbuf.getvalue()).decode("ascii")
    xml_str = (
        f'<pdnImage width="{width}" height="{height}" layers="{layer_count}">'
        f'<custom><thumb png="{b64_thumb}" /></custom>'
        f"</pdnImage>"
    )
    return xml_str.encode("utf-8")


# =============================================================================
# Data Models, Carving, Pre-Synthesis pypdn Probe & Exporters
# =============================================================================

@dataclass
class ChunkRecord:
    layer_index: int
    chunk_number: int
    file_offset: int
    compressed_size: int
    expected_uncompressed: int
    is_gzip: bool = True
    corrupted: bool = False
    salvaged_bytes: int = 0
    raw_bgra: bytes = b""


@dataclass
class LayerRecovery:
    index: int
    name: str
    width: int
    height: int
    opacity: int = 255
    visible: bool = True
    is_background: bool = False
    blend_mode: str = "Normal"
    blend_source: str = "default"
    written_blend_mode: str = "-"
    chunk_size: int = DEFAULT_CHUNK_SIZE
    format_version: int = 0
    header_offset: int = -1
    chunks: dict[int, ChunkRecord] = field(default_factory=dict)
    intact_chunks: int = 0
    salvaged_chunks: int = 0
    missing_chunks: int = 0


@dataclass
class PDNRecoveryReport:
    source_path: Path
    file_size: int
    magic_intact: bool = False
    header_len_intact: bool = False
    xml_recovered: bool = False
    thumbnail_extracted: bool = False
    body_prefix: bytes = b""
    nrbf_start_offset: int = -1
    nrbf_ok: bool = False
    nrbf_error: str = ""
    nrbf_error_offset: int = -1
    nrbf_end_offset: int = -1
    nrbf_memblock_lengths: list[int] = field(default_factory=list)
    probe_status: str = "not-needed"
    pdn_build_strategy: str = "none"
    pypdn_verified: bool = False
    pypdn_error: str = ""
    width: int = 0
    height: int = 0
    expected_layers: int = 0
    xml_bytes: bytes = b""
    body_offset: int = 0
    deferred_start: int = -1
    full_body_gzipped: bool = False
    layers: list[LayerRecovery] = field(default_factory=list)
    repaired_pdn_path: Path | None = None
    ora_path: Path | None = None
    composite_path: Path | None = None
    metadata_json_path: Path | None = None


def advise_sequential(fd: int, length: int) -> None:
    if hasattr(os, "posix_fadvise") and hasattr(os, "POSIX_FADV_SEQUENTIAL"):
        try:
            os.posix_fadvise(fd, 0, length, os.POSIX_FADV_SEQUENTIAL | os.POSIX_FADV_WILLNEED)
        except OSError:
            pass


def parse_or_carve_xml(mm: bytes | mmap.mmap, report: PDNRecoveryReport) -> None:
    size = len(mm)
    if size < 16:
        return

    report.magic_intact = mm[:4] == PDN_MAGIC
    declared_len = int.from_bytes(mm[4:7], "little") if size >= 7 else 0

    xml_start = 7 if report.magic_intact else mm.find(b"<pdnImage", 0, min(size, 1024 * 1024))
    if xml_start < 0:
        xml_start = 7

    xml_end_tag = b"</pdnImage>"
    actual_xml_end = mm.find(xml_end_tag, xml_start, min(size, 16 * 1024 * 1024))

    if actual_xml_end != -1:
        actual_xml_end += len(xml_end_tag)
        actual_len = actual_xml_end - xml_start
        report.header_len_intact = (xml_start == 7) and (declared_len == actual_len)
        report.xml_bytes = bytes(mm[xml_start:actual_xml_end])
        report.body_offset = actual_xml_end
    elif 0 < declared_len <= 16 * 1024 * 1024 and 7 + declared_len <= size:
        report.xml_bytes = bytes(mm[7 : 7 + declared_len])
        report.body_offset = 7 + declared_len

    if not report.xml_bytes:
        return

    try:
        parser = etree.XMLParser(recover=True, remove_blank_text=True)
        root = etree.fromstring(report.xml_bytes, parser=parser)
        if root is not None:
            report.xml_recovered = True
            report.width = int(root.attrib.get("width", 0))
            report.height = int(root.attrib.get("height", 0))
            report.expected_layers = int(root.attrib.get("layers", 0))
    except Exception:
        pass

    if report.width == 0 or report.height == 0:
        w_m = re.search(rb'width\s*=\s*"(\d+)"', report.xml_bytes)
        h_m = re.search(rb'height\s*=\s*"(\d+)"', report.xml_bytes)
        l_m = re.search(rb'layers\s*=\s*"(\d+)"', report.xml_bytes)
        if w_m and h_m:
            report.width = int(w_m.group(1))
            report.height = int(h_m.group(1))
            report.xml_recovered = True
        if l_m:
            report.expected_layers = int(l_m.group(1))


def extract_thumbnail(xml_bytes: bytes, out_dir: Path, stem: str) -> Path | None:
    m = re.search(rb'png\s*=\s*"([A-Za-z0-9+/=\s]+)"', xml_bytes)
    if not m:
        return None
    try:
        raw_png = base64.b64decode(m.group(1))
        if raw_png.startswith(b"\x89PNG"):
            thumb_path = out_dir / f"{stem}_thumbnail.png"
            thumb_path.write_bytes(raw_png)
            return thumb_path
    except Exception:
        pass
    return None


def inflate_full_body_stream(raw_gz: bytes) -> bytes:
    parts: list[bytes] = []
    dobj = zlib.decompressobj(16 + zlib.MAX_WBITS)
    for i in range(0, len(raw_gz), 65536):
        try:
            parts.append(dobj.decompress(raw_gz[i : i + 65536]))
        except zlib.error:
            break
    try:
        parts.append(dobj.flush())
    except zlib.error:
        pass
    return b"".join(parts)


def find_nrbf_start(buf: bytes | mmap.mmap, body_offset: int) -> int:
    window_end = min(len(buf), body_offset + 64)
    idx = buf.find(NRBF_HEADER_SIG, body_offset, window_end)
    if idx != -1:
        return idx
    idx = buf.find(NRBF_HEADER_SHORT, body_offset, window_end)
    if idx != -1:
        return idx
    if body_offset + 3 < len(buf) and buf[body_offset : body_offset + 3] == b"\x00\x01\x00":
        return body_offset + 2
    return body_offset


def decompress_or_salvage_chunk(
    raw_slice: bytes, expected_len: int, is_gzip: bool = True
) -> tuple[bytes, bool, int]:
    if not is_gzip:
        salvaged = min(len(raw_slice), expected_len)
        if salvaged < expected_len:
            return raw_slice[:salvaged] + b"\x00" * (expected_len - salvaged), True, salvaged
        return raw_slice[:expected_len], False, expected_len

    try:
        out = zlib.decompress(raw_slice, 16 + zlib.MAX_WBITS, expected_len)
        if len(out) == expected_len:
            return out, False, expected_len
        if len(out) < expected_len:
            return out + b"\x00" * (expected_len - len(out)), True, len(out)
        return out[:expected_len], False, expected_len
    except zlib.error:
        pass

    salvaged_parts: list[bytes] = []
    dobj = zlib.decompressobj(16 + zlib.MAX_WBITS)
    for i in range(0, len(raw_slice), 2048):
        try:
            salvaged_parts.append(dobj.decompress(raw_slice[i : i + 2048]))
        except zlib.error:
            break

    recovered = b"".join(salvaged_parts)
    if not recovered and len(raw_slice) > 10:
        dobj_raw = zlib.decompressobj(-zlib.MAX_WBITS)
        for i in range(10, len(raw_slice), 2048):
            try:
                salvaged_parts.append(dobj_raw.decompress(raw_slice[i : i + 2048]))
            except zlib.error:
                break
        recovered = b"".join(salvaged_parts)

    salvaged_len = min(len(recovered), expected_len)
    return recovered[:salvaged_len] + b"\x00" * (expected_len - salvaged_len), True, salvaged_len


def _is_valid_memblock_header(
    buf: bytes | mmap.mmap, pos: int, total_layer_bytes: int
) -> tuple[bool, int, int]:
    size = len(buf)
    if pos < 0 or pos + 5 > size:
        return False, -1, 0

    fmt_ver = buf[pos]
    if fmt_ver not in (0, 1):
        return False, -1, 0

    chunk_size = struct.unpack_from(">I", buf, pos + 1)[0]
    if not (1024 <= chunk_size <= 32 * 1024 * 1024):
        return False, -1, 0

    if fmt_ver == 0:
        if pos + 16 > size or buf[pos + 13 : pos + 16] != GZIP_MAGIC:
            return False, -1, 0
        chunk_num, comp_size = struct.unpack_from(">II", buf, pos + 5)
        num_chunks = max(1, math.ceil(total_layer_bytes / chunk_size))
        if chunk_num < num_chunks and 10 <= comp_size <= max(chunk_size * 2, 16 * 1024 * 1024):
            return True, fmt_ver, chunk_size
        return False, -1, 0

    if pos > 0 and buf[pos - 1] == 0x0B and chunk_size in (65536, 131072, 262144, 524288, 1048576):
        return True, fmt_ver, chunk_size

    return False, -1, 0


def find_first_deferred_offset(
    buf: bytes | mmap.mmap, search_start: int, total_layer_bytes: int
) -> int:
    ok, _, _ = _is_valid_memblock_header(buf, search_start, total_layer_bytes)
    if ok:
        return search_start

    pos = max(search_start, 0)
    while True:
        gz_pos = buf.find(GZIP_MAGIC, pos)
        if gz_pos == -1:
            break
        cand = gz_pos - 13
        if cand >= search_start:
            ok, _, _ = _is_valid_memblock_header(buf, cand, total_layer_bytes)
            if ok:
                return cand
        pos = gz_pos + 1

    return -1


def locate_and_carve_layers(
    buf: bytes | mmap.mmap,
    search_start: int,
    width: int,
    height: int,
    expected_layers: int,
    nrbf_layers: list[dict[str, Any]],
    report: PDNRecoveryReport,
) -> list[LayerRecovery]:
    total_layer_bytes = width * height * 4
    size = len(buf)
    first_off = find_first_deferred_offset(buf, search_start, total_layer_bytes)
    report.deferred_start = first_off

    target_count = max(expected_layers, len(nrbf_layers), len(report.nrbf_memblock_lengths))
    layers: list[LayerRecovery] = []

    def _make_layer(
        idx: int, chunk_size: int = DEFAULT_CHUNK_SIZE, fmt_ver: int = 0, hdr_off: int = -1
    ) -> LayerRecovery:
        meta = nrbf_layers[idx] if idx < len(nrbf_layers) else {}
        bm = meta.get("blend_mode")
        return LayerRecovery(
            index=idx,
            name=meta.get("name", f"Layer {idx}"),
            width=width,
            height=height,
            opacity=meta.get("opacity", 255),
            visible=meta.get("visible", True),
            is_background=meta.get("is_background", idx == 0),
            blend_mode=bm if bm else "Normal",
            blend_source="nrbf" if bm else "default",
            chunk_size=chunk_size,
            format_version=fmt_ver,
            header_offset=hdr_off,
        )

    cur = first_off
    max_layers = target_count if target_count > 0 else 256

    while cur != -1 and cur < size and len(layers) < max_layers:
        ok, fmt_ver, chunk_size = _is_valid_memblock_header(buf, cur, total_layer_bytes)
        if not ok:
            next_start = find_first_deferred_offset(buf, cur, total_layer_bytes)
            if next_start == -1:
                break
            cur = next_start
            ok, fmt_ver, chunk_size = _is_valid_memblock_header(buf, cur, total_layer_bytes)
            if not ok:
                break

        idx = len(layers)
        layer = _make_layer(idx, chunk_size=chunk_size, fmt_ver=fmt_ver, hdr_off=cur)
        layers.append(layer)
        cur += 5

        num_chunks = max(1, math.ceil(total_layer_bytes / chunk_size))
        if fmt_ver == 1:
            for c_idx in range(num_chunks):
                exp_b = (
                    total_layer_bytes - c_idx * chunk_size
                    if c_idx == num_chunks - 1
                    else chunk_size
                )
                avail = max(0, min(exp_b, size - cur))
                layer.chunks[c_idx] = ChunkRecord(
                    layer_index=idx,
                    chunk_number=c_idx,
                    file_offset=cur,
                    compressed_size=avail,
                    expected_uncompressed=exp_b,
                    is_gzip=False,
                    corrupted=(avail < exp_b),
                )
                cur += avail
            continue

        chunks_read = 0
        while chunks_read < num_chunks and cur + 11 <= size:
            if chunks_read > 0:
                next_is_layer, _, _ = _is_valid_memblock_header(buf, cur, total_layer_bytes)
                if next_is_layer:
                    break

            chunk_num, comp_size = struct.unpack_from(">II", buf, cur)
            gz_pos = cur + 8

            if chunk_num < num_chunks and buf[gz_pos : gz_pos + 3] == GZIP_MAGIC:
                exp_b = (
                    total_layer_bytes - chunk_num * chunk_size
                    if chunk_num == num_chunks - 1
                    else chunk_size
                )
                next_cur = gz_pos + comp_size
                is_truncated = next_cur > size
                if not is_truncated and chunks_read + 1 < num_chunks and next_cur + 11 <= size:
                    n_cnum, _ = struct.unpack_from(">II", buf, next_cur)
                    next_is_mb, _, _ = _is_valid_memblock_header(buf, next_cur, total_layer_bytes)
                    if not next_is_mb and not (
                        n_cnum < num_chunks and buf[next_cur + 8 : next_cur + 11] == GZIP_MAGIC
                    ):
                        next_gz = buf.find(GZIP_MAGIC, gz_pos + 3)
                        if next_gz != -1 and next_gz - 8 > gz_pos:
                            comp_size = (next_gz - 8) - gz_pos
                            next_cur = next_gz - 8
                            is_truncated = True

                layer.chunks[chunk_num] = ChunkRecord(
                    layer_index=idx,
                    chunk_number=chunk_num,
                    file_offset=gz_pos,
                    compressed_size=min(comp_size, size - gz_pos),
                    expected_uncompressed=exp_b,
                    is_gzip=True,
                    corrupted=is_truncated,
                )
                cur = min(next_cur, size)
                chunks_read += 1
            else:
                next_gz = buf.find(GZIP_MAGIC, cur + 1)
                if next_gz == -1 or next_gz < 8:
                    cur = size
                    break
                if next_gz >= 13:
                    is_mb, _, _ = _is_valid_memblock_header(buf, next_gz - 13, total_layer_bytes)
                    if is_mb:
                        cur = next_gz - 13
                        break
                cur = next_gz - 8

    ref_cs = layers[0].chunk_size if layers else DEFAULT_CHUNK_SIZE
    while len(layers) < target_count:
        layers.append(_make_layer(len(layers), chunk_size=ref_cs))

    return layers


def parallel_reconstruct_layers(
    buf: bytes | mmap.mmap, layers: list[LayerRecovery], workers: int = HW_THREADS
) -> list[np.ndarray]:
    tasks: list[tuple[ChunkRecord, bytes]] = []
    buf_len = len(buf)
    for layer in layers:
        for ch in layer.chunks.values():
            end_off = min(buf_len, ch.file_offset + ch.compressed_size)
            tasks.append((ch, bytes(buf[ch.file_offset : end_off])))

    def _worker(item: tuple[ChunkRecord, bytes]) -> None:
        rec, raw_bytes = item
        data, is_corrupt, salvaged = decompress_or_salvage_chunk(
            raw_bytes, rec.expected_uncompressed, is_gzip=rec.is_gzip
        )
        rec.raw_bgra = data
        rec.corrupted = rec.corrupted or is_corrupt
        rec.salvaged_bytes = salvaged

    if tasks:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            list(pool.map(_worker, tasks))

    rgba_layers: list[np.ndarray] = []
    for layer in layers:
        total_bytes = layer.width * layer.height * 4
        if total_bytes <= 0:
            continue
        num_chunks = math.ceil(total_bytes / layer.chunk_size)
        layer_buf = bytearray(total_bytes)

        for c_idx in range(num_chunks):
            start_b = c_idx * layer.chunk_size
            exp_b = min(layer.chunk_size, total_bytes - start_b)
            rec = layer.chunks.get(c_idx)
            if rec is None:
                layer.missing_chunks += 1
            else:
                if rec.corrupted:
                    layer.salvaged_chunks += 1
                else:
                    layer.intact_chunks += 1
                layer_buf[start_b : start_b + exp_b] = rec.raw_bgra[:exp_b]
                rec.raw_bgra = b""

        bgra_arr = np.frombuffer(layer_buf, dtype=np.uint8).reshape((layer.height, layer.width, 4))
        rgba_layers.append(bgra_arr[:, :, [2, 1, 0, 3]].copy())

    return rgba_layers


def _apply_pdn_blend_fn(b: np.ndarray, s: np.ndarray, mode: str) -> np.ndarray:
    if mode == "Normal":
        return s
    if mode == "Multiply":
        return b * s
    if mode == "Additive":
        return np.minimum(1.0, b + s)
    if mode == "ColorBurn":
        return np.where(s <= 1e-6, 0.0, np.maximum(0.0, 1.0 - (1.0 - b) / np.maximum(s, 1e-6)))
    if mode == "ColorDodge":
        return np.where(s >= 1.0 - 1e-6, 1.0, np.minimum(1.0, b / np.maximum(1.0 - s, 1e-6)))
    if mode == "Reflect":
        return np.where(s >= 1.0 - 1e-6, 1.0, np.minimum(1.0, (b * b) / np.maximum(1.0 - s, 1e-6)))
    if mode == "Glow":
        return np.where(b >= 1.0 - 1e-6, 1.0, np.minimum(1.0, (s * s) / np.maximum(1.0 - b, 1e-6)))
    if mode == "Overlay":
        return np.where(b < 0.5, 2.0 * b * s, 1.0 - 2.0 * (1.0 - b) * (1.0 - s))
    if mode == "Difference":
        return np.abs(b - s)
    if mode == "Negation":
        return 1.0 - np.abs(1.0 - b - s)
    if mode == "Lighten":
        return np.maximum(b, s)
    if mode == "Darken":
        return np.minimum(b, s)
    if mode == "Screen":
        return 1.0 - (1.0 - b) * (1.0 - s)
    if mode == "Xor":
        b_u8 = np.clip(b * 255.0 + 0.5, 0, 255).astype(np.uint8)
        s_u8 = np.clip(s * 255.0 + 0.5, 0, 255).astype(np.uint8)
        return np.bitwise_xor(b_u8, s_u8).astype(np.float32) / 255.0
    return s


def composite_rgba_layers(
    rgba_layers: list[np.ndarray], layers_meta: list[LayerRecovery]
) -> np.ndarray:
    h, w, _ = rgba_layers[0].shape
    dst_rgb = np.zeros((h, w, 3), dtype=np.float32)
    dst_a = np.zeros((h, w, 1), dtype=np.float32)

    for arr, meta in zip(rgba_layers, layers_meta):
        if not meta.visible or meta.opacity == 0:
            continue
        src_rgb = arr[:, :, :3].astype(np.float32) / 255.0
        src_a = (arr[:, :, 3:4].astype(np.float32) / 255.0) * (meta.opacity / 255.0)

        blended_rgb = _apply_pdn_blend_fn(dst_rgb, src_rgb, meta.blend_mode)
        out_a = src_a + dst_a * (1.0 - src_a)
        safe_out_a = np.where(out_a > 1e-6, out_a, 1.0)

        num_rgb = (
            (1.0 - src_a) * dst_a * dst_rgb
            + (1.0 - dst_a) * src_a * src_rgb
            + src_a * dst_a * blended_rgb
        )
        dst_rgb = np.where(out_a > 1e-6, num_rgb / safe_out_a, 0.0)
        dst_a = out_a

    out = np.empty((h, w, 4), dtype=np.uint8)
    out[:, :, :3] = np.clip(dst_rgb * 255.0 + 0.5, 0, 255).astype(np.uint8)
    out[:, :, 3:4] = np.clip(dst_a * 255.0 + 0.5, 0, 255).astype(np.uint8)
    return out


def _encode_deferred_pixel_blocks(
    rgba_layers: list[np.ndarray],
    layers_meta: list[LayerRecovery],
    req_blocks: int,
    fallback_lengths: list[int],
    forced_chunk_size: int | None = None,
) -> bytes:
    h, w, _ = rgba_layers[0].shape
    default_cs = forced_chunk_size or (layers_meta[0].chunk_size if layers_meta else DEFAULT_CHUNK_SIZE)

    def _compress_slice(data: bytes) -> bytes:
        return zlib.compress(data, level=6, wbits=16 + zlib.MAX_WBITS)

    out = io.BytesIO()
    with ThreadPoolExecutor(max_workers=HW_THREADS) as pool:
        for idx in range(req_blocks):
            if idx < len(rgba_layers):
                bgra_bytes = rgba_layers[idx][:, :, [2, 1, 0, 3]].tobytes()
                cs = forced_chunk_size or layers_meta[idx].chunk_size
            else:
                exp_len = fallback_lengths[idx] if idx < len(fallback_lengths) else w * h * 4
                bgra_bytes = b"\x00" * exp_len
                cs = default_cs

            total_b = len(bgra_bytes)
            num_chunks = max(1, math.ceil(total_b / cs))
            slices = [bgra_bytes[c * cs : min(total_b, (c + 1) * cs)] for c in range(num_chunks)]
            compressed_chunks = list(pool.map(_compress_slice, slices))

            out.write(struct.pack(">BI", 0, cs))
            for c_idx, gz_payload in enumerate(compressed_chunks):
                out.write(struct.pack(">II", c_idx, len(gz_payload)))
                out.write(gz_payload)

    return out.getvalue()


def _write_pdn_file(
    out_path: Path,
    xml_bytes: bytes,
    body_prefix: bytes,
    nrbf_payload: bytes,
    deferred_bytes: bytes,
    wrap_gzip: bool = False,
) -> None:
    body = nrbf_payload + deferred_bytes
    if wrap_gzip:
        payload = zlib.compress(body, level=6, wbits=16 + zlib.MAX_WBITS)
    else:
        payload = body_prefix + body

    with open(out_path, "wb") as fh:
        fh.write(PDN_MAGIC)
        fh.write(len(xml_bytes).to_bytes(3, "little"))
        fh.write(xml_bytes)
        fh.write(payload)


def enrich_metadata_pre_synthesis(
    work_buf: bytes | mmap.mmap,
    report: PDNRecoveryReport,
    rgba_layers: list[np.ndarray],
) -> None:
    if not report.layers:
        return

    src_nrbf_start = report.nrbf_start_offset
    if src_nrbf_start < 0:
        return

    if report.nrbf_ok and report.nrbf_end_offset > src_nrbf_start:
        src_nrbf_end = report.nrbf_end_offset
    elif report.deferred_start > src_nrbf_start:
        src_nrbf_end = report.deferred_start
    else:
        src_nrbf_end = min(len(work_buf), src_nrbf_start + 512 * 1024)

    orig_nrbf_slice = bytes(work_buf[src_nrbf_start:src_nrbf_end])

    if HAS_PYPDN and rgba_layers:
        probe_ok = False
        try:
            minimal_xml = f'<pdnImage width="{report.width}" height="{report.height}" layers="{len(report.layers)}" />'.encode("utf-8")
            req_b = max(len(rgba_layers), report.expected_layers, len(report.nrbf_memblock_lengths)) + 2
            probe_deferred = _encode_deferred_pixel_blocks(rgba_layers, report.layers, req_b, report.nrbf_memblock_lengths)
            with tempfile.NamedTemporaryFile(suffix=".pdn", delete=False) as tf:
                probe_path = Path(tf.name)
            try:
                _write_pdn_file(probe_path, minimal_xml, b"\x00\x01", orig_nrbf_slice, probe_deferred, wrap_gzip=False)
                img = pypdn.read(str(probe_path))
                probe_ok = True
                report.probe_status = f"pypdn-probe OK ({len(img.layers)} layers)"
                for idx, p_layer in enumerate(img.layers):
                    if idx < len(report.layers):
                        lm = report.layers[idx]
                        bm = normalize_blend_mode(getattr(p_layer, "blendMode", None))
                        if bm and (lm.blend_source == "default" or (lm.blend_mode == "Normal" and bm != "Normal")):
                            lm.blend_mode = bm
                            lm.blend_source = "pypdn-probe"
                        if getattr(p_layer, "name", None) and lm.name == f"Layer {idx}":
                            lm.name = str(p_layer.name)
                        if hasattr(p_layer, "opacity") and isinstance(p_layer.opacity, int):
                            lm.opacity = max(0, min(255, p_layer.opacity))
                        if hasattr(p_layer, "visible"):
                            lm.visible = bool(p_layer.visible)
                        if hasattr(p_layer, "isBackground"):
                            lm.is_background = bool(p_layer.isBackground)
            finally:
                probe_path.unlink(missing_ok=True)
        except Exception as exc:
            report.probe_status = f"pypdn-probe failed ({exc})"

        if probe_ok:
            if all(l.blend_mode == "Normal" for l in report.layers):
                carved = carve_blend_modes_binary(orig_nrbf_slice)
                if any(m != "Normal" for m in carved):
                    for idx, mode in enumerate(carved):
                        if idx < len(report.layers) and mode != "Normal":
                            report.layers[idx].blend_mode = mode
                            report.layers[idx].blend_source = "binary-carve"
            return

    needs_carve = any(l.blend_source == "default" for l in report.layers) or all(
        l.blend_mode == "Normal" for l in report.layers
    )
    if needs_carve:
        carved = carve_blend_modes_binary(orig_nrbf_slice)
        if carved:
            for idx, mode in enumerate(carved):
                if idx < len(report.layers):
                    lm = report.layers[idx]
                    if lm.blend_source == "default" or (lm.blend_mode == "Normal" and mode != "Normal"):
                        lm.blend_mode = mode
                        lm.blend_source = "binary-carve"


def verify_written_pdn_with_pypdn(pdn_path: Path, report: PDNRecoveryReport, need_flat: bool = True) -> np.ndarray | None:
    if not HAS_PYPDN or not pdn_path.exists():
        return None
    try:
        img = pypdn.read(str(pdn_path))
        report.pypdn_verified = True
        report.pypdn_error = ""
        for idx, p_layer in enumerate(img.layers):
            if idx < len(report.layers):
                bm = normalize_blend_mode(getattr(p_layer, "blendMode", None))
                report.layers[idx].written_blend_mode = bm or "Normal"
        if not need_flat:
            return None
        try:
            with np.errstate(divide="ignore", invalid="ignore"):
                flat = img.flatten(asByte=True)
            if isinstance(flat, np.ndarray) and flat.ndim == 3 and flat.shape[2] == 4:
                return flat.astype(np.uint8)
        except Exception:
            pass
        return None
    except Exception as exc:
        report.pypdn_verified = False
        report.pypdn_error = str(exc)
        return None


def export_openraster_ora(
    rgba_layers: list[np.ndarray],
    layers_meta: list[LayerRecovery],
    composite_arr: np.ndarray,
    out_path: Path,
) -> None:
    h, w, _ = composite_arr.shape
    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("mimetype", b"image/openraster", compress_type=zipfile.ZIP_STORED)
        stack_xml = [
            '<?xml version="1.0" encoding="UTF-8"?>',
            f'<image version="0.0.3" w="{w}" h="{h}">',
            "  <stack>",
        ]
        for idx in range(len(rgba_layers) - 1, -1, -1):
            meta = layers_meta[idx]
            rel_png = f"data/layer_{idx:03d}.png"
            buf = io.BytesIO()
            Image.fromarray(rgba_layers[idx], mode="RGBA").save(buf, format="PNG", compress_level=4)
            zf.writestr(rel_png, buf.getvalue(), compress_type=zipfile.ZIP_STORED)

            vis = "visible" if meta.visible else "hidden"
            op = meta.opacity / 255.0
            ora_op = PDN_TO_ORA_COMPOSITE.get(meta.blend_mode, "svg:src-over")
            display_name = f"{meta.name} [PDN:{meta.blend_mode}]" if meta.blend_mode in ORA_UNSUPPORTED_MODES else meta.name
            safe_name = display_name.replace("&", "&amp;").replace('"', "&quot;").replace("<", "&lt;")
            stack_xml.append(
                f'    <layer name="{safe_name}" src="{rel_png}" x="0" y="0" '
                f'opacity="{op:.4f}" visibility="{vis}" composite-op="{ora_op}"/>'
            )
        stack_xml.extend(["  </stack>", "</image>"])
        zf.writestr("stack.xml", "\n".join(stack_xml).encode("utf-8"))

        merged_buf = io.BytesIO()
        comp_img = Image.fromarray(composite_arr, mode="RGBA")
        comp_img.save(merged_buf, format="PNG", compress_level=4)
        zf.writestr("mergedimage.png", merged_buf.getvalue(), compress_type=zipfile.ZIP_STORED)

        thumb_img = comp_img.copy()
        thumb_img.thumbnail((256, 256), Image.Resampling.LANCZOS)
        thumb_buf = io.BytesIO()
        thumb_img.save(thumb_buf, format="PNG")
        zf.writestr("Thumbnails/thumbnail.png", thumb_buf.getvalue(), compress_type=zipfile.ZIP_STORED)


def run_bisect_ref(tpl: ReferenceTemplate, out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    tw, th = 256, 256
    ty, tx = np.mgrid[0:th, 0:tw].astype(np.uint8)
    l0 = np.stack([tx, ty, np.full_like(tx, 160), np.full_like(tx, 255)], axis=-1)
    l1 = np.zeros((th, tw, 4), dtype=np.uint8)
    l1[40:216, 40:216] = [220, 80, 80, 200]
    l2 = np.zeros((th, tw, 4), dtype=np.uint8)
    l2[90:240, 90:240] = [60, 200, 255, 220]
    metas = [
        LayerRecovery(0, "Background", tw, th, opacity=255, visible=True, is_background=True, blend_mode="Normal", chunk_size=tpl.chunk_size),
        LayerRecovery(1, "Multiply Red", tw, th, opacity=210, visible=True, is_background=False, blend_mode="Multiply", chunk_size=tpl.chunk_size),
        LayerRecovery(2, "Overlay Cyan", tw, th, opacity=255, visible=True, is_background=False, blend_mode="Overlay", chunk_size=tpl.chunk_size),
    ]
    comp = composite_rgba_layers([l0, l1, l2], metas)
    fresh_xml = build_clean_xml_header(tw, th, len(metas), comp)
    nrbf_b = synthesize_nrbf_from_template(tw, th, metas, tpl)
    def_b = _encode_deferred_pixel_blocks([l0, l1, l2], metas, len(metas), [], forced_chunk_size=tpl.chunk_size)
    out_path = out_dir / "compat_multilayer_test.pdn"
    _write_pdn_file(out_path, fresh_xml, tpl.body_prefix, nrbf_b, def_b, wrap_gzip=tpl.full_body_gzipped)

    rep = PDNRecoveryReport(source_path=out_path, file_size=out_path.stat().st_size, layers=metas)
    verify_written_pdn_with_pypdn(out_path, rep)
    console.print(
        Panel(
            f"Generated [cyan]{out_path}[/cyan] using template: [bold]{tpl.source_path}[/bold]\n"
            f"pypdn read back blend modes: [magenta]{[l.written_blend_mode for l in metas]}[/magenta]\n"
            f"Open in Paint.NET and verify Layer 1 = Multiply, Layer 2 = Overlay."
        )
    )


def build_repaired_pdn(
    work_buf: bytes | mmap.mmap,
    report: PDNRecoveryReport,
    rgba_layers: list[np.ndarray],
    composite_arr: np.ndarray,
    out_path: Path,
    ref_tpl: ReferenceTemplate | None,
    keep_orig_nrbf: bool = False,
    need_flat: bool = True,
) -> tuple[bool, np.ndarray | None]:
    if not rgba_layers or not report.layers:
        return False, None

    clean_xml = build_clean_xml_header(report.width, report.height, len(report.layers), composite_arr)

    can_use_orig = (
        (keep_orig_nrbf or ref_tpl is None)
        and report.nrbf_ok
        and report.nrbf_start_offset >= 0
        and report.nrbf_end_offset > report.nrbf_start_offset
        and len(report.nrbf_memblock_lengths) == len(rgba_layers)
    )
    if can_use_orig:
        nrbf_bytes = bytes(work_buf[report.nrbf_start_offset : report.nrbf_end_offset])
        deferred = _encode_deferred_pixel_blocks(
            rgba_layers, report.layers, len(report.nrbf_memblock_lengths), report.nrbf_memblock_lengths
        )
        _write_pdn_file(
            out_path, clean_xml, report.body_prefix, nrbf_bytes, deferred, wrap_gzip=report.full_body_gzipped
        )
        report.pdn_build_strategy = "original-nrbf"
        flat = verify_written_pdn_with_pypdn(out_path, report, need_flat=need_flat)
        if report.pypdn_verified or not HAS_PYPDN:
            return True, flat

    if ref_tpl is None:
        report.pdn_build_strategy = "skipped (run --bake-in-place ref_3511.pdn or pass --ref)"
        return False, None

    synth_nrbf = synthesize_nrbf_from_template(report.width, report.height, report.layers, ref_tpl)
    check = NRBFReader(synth_nrbf, 0)
    if not check.parse():
        raise RuntimeError(f"NRBF self-check failed at 0x{check.error_offset:X}: {check.error}")

    deferred = _encode_deferred_pixel_blocks(
        rgba_layers, report.layers, len(rgba_layers), [], forced_chunk_size=ref_tpl.chunk_size
    )
    _write_pdn_file(
        out_path,
        clean_xml,
        ref_tpl.body_prefix,
        synth_nrbf,
        deferred,
        wrap_gzip=ref_tpl.full_body_gzipped,
    )
    report.pdn_build_strategy = (
        "embedded-3.5.11" if str(ref_tpl.source_path) == "<embedded-3.5.11>" else "cloned-from-ref"
    )
    flat = verify_written_pdn_with_pypdn(out_path, report, need_flat=need_flat)
    return True, flat


def process_pdn_file(
    pdn_path: Path,
    out_root: Path,
    rel_parent: Path,
    output_mode: str = "all",
    ref_tpl: ReferenceTemplate | None = None,
    keep_orig_nrbf: bool = False,
    inspect_only: bool = False,
) -> PDNRecoveryReport:
    file_size = pdn_path.stat().st_size
    report = PDNRecoveryReport(source_path=pdn_path, file_size=file_size)

    if output_mode == "pdn":
        target_dir = out_root / rel_parent
        repaired_pdn = target_dir / f"{pdn_path.stem}_repaired.pdn"
    else:
        target_dir = out_root / rel_parent / f"{pdn_path.stem}_recovered"
        repaired_pdn = target_dir / f"{pdn_path.stem}_repaired.pdn"

    if not inspect_only:
        target_dir.mkdir(parents=True, exist_ok=True)

    with open(pdn_path, "rb") as fh:
        advise_sequential(fh.fileno(), file_size)
        with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            parse_or_carve_xml(mm, report)
            if report.xml_bytes and not inspect_only and output_mode == "all":
                thumb_path = extract_thumbnail(report.xml_bytes, target_dir, pdn_path.stem)
                report.thumbnail_extracted = thumb_path is not None

            work_buf: bytes | mmap.mmap = mm
            work_body_off = report.body_offset
            if work_body_off + 2 <= file_size and mm[work_body_off : work_body_off + 2] == b"\x1f\x8b":
                report.full_body_gzipped = True
                work_buf = inflate_full_body_stream(bytes(mm[work_body_off:]))
                work_body_off = 0

            nrbf_start = find_nrbf_start(work_buf, work_body_off)
            report.nrbf_start_offset = nrbf_start
            report.body_prefix = b"" if report.full_body_gzipped else bytes(work_buf[work_body_off:nrbf_start])

            nrbf = NRBFReader(work_buf, nrbf_start)
            nrbf.parse()
            report.nrbf_ok = nrbf.ok
            report.nrbf_error = nrbf.error
            report.nrbf_error_offset = nrbf.error_offset
            report.nrbf_end_offset = nrbf.message_end_offset

            nw, nh, nrbf_layers, mb_lens = nrbf.extract_document_info()
            report.nrbf_memblock_lengths = mb_lens
            if report.width == 0 and nw > 0:
                report.width, report.height = nw, nh
            if report.expected_layers == 0 and nrbf_layers:
                report.expected_layers = len(nrbf_layers)

            search_start = nrbf.message_end_offset if nrbf.ok else nrbf_start

            if report.width > 0 and report.height > 0:
                report.layers = locate_and_carve_layers(
                    work_buf,
                    search_start,
                    report.width,
                    report.height,
                    report.expected_layers,
                    nrbf_layers,
                    report,
                )
                rgba_layers = parallel_reconstruct_layers(work_buf, report.layers)

                enrich_metadata_pre_synthesis(work_buf, report, rgba_layers)

                if not inspect_only and rgba_layers:
                    comp_arr = composite_rgba_layers(rgba_layers, report.layers)
                    ok_pdn, pypdn_flat = build_repaired_pdn(
                        work_buf,
                        report,
                        rgba_layers,
                        comp_arr,
                        repaired_pdn,
                        ref_tpl=ref_tpl,
                        keep_orig_nrbf=keep_orig_nrbf,
                        need_flat=(output_mode == "all"),
                    )
                    if ok_pdn:
                        report.repaired_pdn_path = repaired_pdn

                    if output_mode == "all":
                        final_comp = pypdn_flat if pypdn_flat is not None else comp_arr
                        for layer_meta, rgba_arr in zip(report.layers, rgba_layers):
                            safe_label = re.sub(r"[^A-Za-z0-9_.-]+", "_", layer_meta.name).strip("_")
                            layer_png = (
                                target_dir
                                / f"layer_{layer_meta.index:02d}_{safe_label}_{layer_meta.blend_mode}.png"
                            )
                            Image.fromarray(rgba_arr, mode="RGBA").save(layer_png, format="PNG")

                        comp_path = target_dir / f"{pdn_path.stem}_composite.png"
                        Image.fromarray(final_comp, mode="RGBA").save(comp_path, format="PNG")
                        report.composite_path = comp_path

                        ora_path = target_dir / f"{pdn_path.stem}_layered.ora"
                        export_openraster_ora(rgba_layers, report.layers, final_comp, ora_path)
                        report.ora_path = ora_path

                        meta_json = target_dir / f"{pdn_path.stem}_layers_metadata.json"
                        meta_payload = {
                            "source": str(pdn_path),
                            "width": report.width,
                            "height": report.height,
                            "orig_nrbf_intact": report.nrbf_ok,
                            "orig_nrbf_error": report.nrbf_error,
                            "probe_status": report.probe_status,
                            "pdn_build_strategy": report.pdn_build_strategy,
                            "pypdn_verified": report.pypdn_verified,
                            "layers_bottom_to_top": [
                                {
                                    "index": l.index,
                                    "name": l.name,
                                    "extracted_blend_mode": l.blend_mode,
                                    "blend_source": l.blend_source,
                                    "written_blend_mode": l.written_blend_mode,
                                    "opacity": l.opacity,
                                    "visible": l.visible,
                                    "intact_chunks": l.intact_chunks,
                                    "salvaged_chunks": l.salvaged_chunks,
                                    "missing_chunks": l.missing_chunks,
                                }
                                for l in report.layers
                            ],
                        }
                        meta_json.write_text(json.dumps(meta_payload, indent=2), encoding="utf-8")
                        report.metadata_json_path = meta_json

    return report


def print_diag(r: PDNRecoveryReport) -> None:
    console.print(
        Panel(
            f"[bold]File:[/bold] {r.source_path} ({r.file_size:,} B)\n"
            f"[bold]Canvas:[/bold] {r.width}x{r.height} | [bold]XML Layers:[/bold] {r.expected_layers}\n"
            f"[bold]Source NRBF:[/bold] "
            + (
                f"[green]INTACT (0x{r.nrbf_start_offset:X} -> 0x{r.nrbf_end_offset:X})[/green]"
                if r.nrbf_ok
                else f"[red]FAILED at 0x{r.nrbf_error_offset:X}: {r.nrbf_error}[/red]"
            )
            + f"\n[bold]Pre-Synthesis Probe:[/bold] {r.probe_status}\n"
            f"[bold]Build Strategy:[/bold] [cyan]{r.pdn_build_strategy}[/cyan] | "
            f"[bold]Final pypdn Audit:[/bold] {'[green]PASS[/green]' if r.pypdn_verified else f'[red]FAIL ({r.pypdn_error})[/red]'}",
            title="PDN Recovery Diagnostics (v10)",
        )
    )
    if r.layers:
        lt = Table(title="Layer Stack Audit (Bottom to Top)", show_lines=True)
        lt.add_column("#", justify="right")
        lt.add_column("Name", style="cyan")
        lt.add_column("Extracted Blend", style="magenta")
        lt.add_column("Source Engine", justify="center")
        lt.add_column("Written in PDN", style="green")
        lt.add_column("Opacity", justify="right")
        lt.add_column("Chunks (OK/Salv/Miss)", justify="center")
        for l in r.layers:
            lt.add_row(
                str(l.index),
                l.name,
                l.blend_mode,
                l.blend_source,
                l.written_blend_mode,
                f"{l.opacity}/255",
                f"[green]{l.intact_chunks}[/green]/[yellow]{l.salvaged_chunks}[/yellow]/[red]{l.missing_chunks}[/red]",
            )
        console.print(lt)


def print_batch_summary(reports: list[PDNRecoveryReport]) -> None:
    table = Table(title=f"Batch PDN Recovery Summary ({len(reports)} files)", show_lines=True)
    table.add_column("File", style="cyan", no_wrap=True)
    table.add_column("Canvas", justify="center")
    table.add_column("Strategy", justify="center")
    table.add_column("Non-Normal Blend Modes", style="magenta")
    table.add_column("Chunks (OK/Salv/Miss)", justify="center")
    table.add_column("pypdn", justify="center")
    table.add_column("Output", style="green")

    for r in reports:
        dims = f"{r.width}x{r.height}" if r.width else "Unknown"
        modes = sorted({l.blend_mode for l in r.layers if l.blend_mode != "Normal"})
        mode_str = ", ".join(modes) if modes else ("Normal only" if r.layers else "-")
        ok_c = sum(l.intact_chunks for l in r.layers)
        salv_c = sum(l.salvaged_chunks for l in r.layers)
        miss_c = sum(l.missing_chunks for l in r.layers)
        pypdn_str = "[green]PASS[/green]" if r.pypdn_verified else ("[red]FAIL[/red]" if HAS_PYPDN else "-")
        out_str = str(r.repaired_pdn_path.name) if r.repaired_pdn_path else "[red]None[/red]"
        table.add_row(
            r.source_path.name,
            dims,
            r.pdn_build_strategy,
            mode_str,
            f"[green]{ok_c}[/green]/[yellow]{salv_c}[/yellow]/[red]{miss_c}[/red]",
            pypdn_str,
            out_str,
        )
    console.print(table)


def discover_targets(target_path: Path, recursive: bool) -> tuple[Path, list[Path]]:
    if target_path.is_file():
        return target_path.parent, [target_path]
    pattern = "**/*.pdn" if recursive else "*.pdn"
    found = [
        p
        for p in sorted(target_path.glob(pattern))
        if p.is_file() and not p.stem.endswith("_repaired")
    ]
    return target_path, found


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Forensic recovery, triple-engine blend extraction, and Paint.NET (.pdn) batch repair."
    )
    parser.add_argument("target", nargs="?", help="Single .pdn file OR a directory of .pdn files.")
    parser.add_argument(
        "-o", "--output-dir", type=Path, default=Path("./pdn_recovered_output"),
        help="Destination directory (default: ./pdn_recovered_output).",
    )
    parser.add_argument(
        "--ref", type=Path, default=None,
        help="Optional healthy .pdn file to override the embedded Paint.NET v3.5.11 NRBF schema.",
    )
    parser.add_argument(
        "--bake-in-place", type=Path, default=None,
        help="One-time setup: embed a pixel-free NRBF schema from a blank .pdn directly into this script.",
    )
    parser.add_argument(
        "--bake-ref", type=Path, default=None,
        help="Print the embeddable EMBEDDED_3511_TEMPLATE constant from a blank .pdn without modifying files.",
    )
    parser.add_argument(
        "--test-compat", action="store_true",
        help="Generate a 3-layer test .pdn (Normal, Multiply, Overlay) using the embedded or --ref template.",
    )
    parser.add_argument(
        "--output-mode", choices=("all", "pdn"), default="all",
        help="Export all formats (.pdn, .ora, .png, .json) or only repaired .pdn files (default: all).",
    )
    parser.add_argument(
        "--pdn-only", action="store_true",
        help="Shorthand for --output-mode pdn (writes ONLY *_repaired.pdn files).",
    )
    parser.add_argument(
        "--keep-orig-nrbf", action="store_true",
        help="Prefer keeping the source file's original NRBF bytes if intact instead of rebuilding from template.",
    )
    parser.add_argument(
        "--no-recursive", action="store_true",
        help="When target is a directory, only scan top-level .pdn files.",
    )
    parser.add_argument("--diag", action="store_true", help="Print detailed layer blend audit per file.")
    parser.add_argument("--inspect", action="store_true", help="Inspect without writing output files.")
    args = parser.parse_args()

    if args.bake_in_place:
        bake_template_in_place(args.bake_in_place)
        return 0

    if args.bake_ref:
        print(format_baked_template_block(args.bake_ref))
        return 0

    ref_tpl = load_reference_template(args.ref) if args.ref else load_embedded_template()

    if args.test_compat:
        if ref_tpl is None:
            console.print("[red]Error:[/red] No embedded template found. Run `--bake-in-place ref_3511.pdn` once first.")
            return 1
        run_bisect_ref(ref_tpl, args.output_dir)
        return 0

    if not args.target:
        parser.print_help()
        return 0

    out_mode = "pdn" if args.pdn_only else args.output_mode
    t_path = Path(args.target)
    if not t_path.exists():
        console.print(f"[red]Error:[/red] Target '{t_path}' does not exist.")
        return 1

    base_root, targets = discover_targets(t_path, recursive=not args.no_recursive)
    if not targets:
        console.print(f"[yellow]No .pdn files found in '{t_path}'.[/yellow]")
        return 0

    if not args.inspect:
        args.output_dir.mkdir(parents=True, exist_ok=True)

    reports: list[PDNRecoveryReport] = []
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("{task.completed}/{task.total}"),
        TimeElapsedColumn(),
        console=console,
    ) as progress:
        task = progress.add_task("Processing .pdn files...", total=len(targets))
        for pdn_file in targets:
            progress.update(task, description=f"Processing [cyan]{pdn_file.name}[/cyan]...")
            rel_parent = pdn_file.parent.relative_to(base_root) if t_path.is_dir() else Path(".")
            reports.append(
                process_pdn_file(
                    pdn_file,
                    args.output_dir,
                    rel_parent=rel_parent,
                    output_mode=out_mode,
                    ref_tpl=ref_tpl,
                    keep_orig_nrbf=args.keep_orig_nrbf,
                    inspect_only=args.inspect,
                )
            )
            progress.advance(task)

    if args.diag or len(reports) == 1:
        for r in reports:
            print_diag(r)
    else:
        print_batch_summary(reports)
    return 0


if __name__ == "__main__":
    sys.exit(main())
