"""Round-trip corruption and blend-mode preservation tests for pdn-recover."""

from pathlib import Path
import pytest

from pdn_recover.cli import (
    PDN_MAGIC,
    load_embedded_template,
    process_pdn_file,
    run_bisect_ref,
)


def test_embedded_template_is_baked() -> None:
    tpl = load_embedded_template()
    assert tpl is not None, (
        "EMBEDDED_3511_TEMPLATE is None. Run `python src/pdn_recover/cli.py "
        "--bake-in-place ref_3511.pdn` before running tests or publishing."
    )
    assert "PaintDotNet.Document" in tpl.schemas_by_name
    assert "PaintDotNet.BitmapLayer" in tpl.schemas_by_name


def test_corrupted_header_and_truncated_chunk_roundtrip(tmp_path: Path) -> None:
    tpl = load_embedded_template()
    if tpl is None:
        pytest.skip("Embedded template not yet baked into cli.py")

    # 1. Generate a clean 3-layer test .pdn (Normal, Multiply, Overlay)
    seed_dir = tmp_path / "seed"
    run_bisect_ref(tpl, seed_dir)
    clean_pdn = seed_dir / "compat_multilayer_test.pdn"
    assert clean_pdn.exists()

    # 2. Inject real corruption: break 24-bit XML length prefix and truncate trailing bytes
    raw = bytearray(clean_pdn.read_bytes())
    assert raw[:4] == PDN_MAGIC
    orig_xml_len = int.from_bytes(raw[4:7], "little")
    raw[4:7] = ((orig_xml_len + 512) & 0xFFFFFF).to_bytes(3, "little")
    corrupted_pdn = tmp_path / "corrupted_sample.pdn"
    corrupted_pdn.write_bytes(bytes(raw[:-24]))

    # 3. Repair in --pdn-only mode
    out_dir = tmp_path / "out_pdn_only"
    report = process_pdn_file(
        corrupted_pdn,
        out_dir,
        rel_parent=Path("."),
        output_mode="pdn",
        ref_tpl=tpl,
    )

    assert report.repaired_pdn_path is not None
    assert report.repaired_pdn_path.exists()
    assert report.pypdn_verified is True
    assert report.width == 256 and report.height == 256
    assert [l.blend_mode for l in report.layers] == ["Normal", "Multiply", "Overlay"]
    assert [l.written_blend_mode for l in report.layers] == ["Normal", "Multiply", "Overlay"]
