# pdn-recover

Forensic recovery and binary repair tool for corrupted **Paint.NET (`.pdn`)** files.

`pdn-recover` fixes broken `PDN3` / XML headers, reconstructs damaged `.NET BinaryFormatter` (MS-NRBF) metadata graphs, carves and salvages truncated or CRC-damaged per-layer GZip pixel strips in parallel, and preserves layer names, opacity, visibility, and all 14 Paint.NET blend modes.

## Features
- **Zero External Assets Needed:** Ships with a compact, pixel-free Paint.NET v3.5.11 MS-NRBF metadata template (natively opened by Paint.NET 3.5.11, 4.x, and 5.x).
- **Triple-Engine Blend Mode Recovery:** Combines a fault-tolerant MS-NRBF parser, a pre-synthesis `pypdn` probe, and a raw binary NRBF carver so blend modes (`Normal`, `Multiply`, `Additive`, `ColorBurn`, `ColorDodge`, `Reflect`, `Glow`, `Overlay`, `Difference`, `Negation`, `Lighten`, `Darken`, `Screen`, `Xor`) survive even when metadata is damaged.
- **Parallel Chunk Salvage:** Uses `mmap` + multi-threaded GZip carving to recover intact pixel data up to the exact corrupted deflate bit without shifting scanline stride.
- **Single-File or Batch Directory Processing:** Outputs either the full recovery bundle (`.pdn`, `.ora`, `_composite.png`, individual layer PNGs, thumbnail, JSON audit) or strictly repaired `.pdn` files (`--pdn-only`).

## Installation

Python **3.10–3.12** is required (`pypdn` depends on `numpy < 2`).

```bash
git clone https://github.com/t8ja/pdn-recover.git
cd pdn-recover

# Option A: Conda
conda create -y -n pdn-recover python=3.11
conda activate pdn-recover
pip install -e .

# Option B: Standard venv
python3.11 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e .
```

## Usage

### Repair a single corrupted `.pdn` file (exports all formats)
```bash
pdn-recover broken.pdn -o ./recovered
```

Outputs inside `./recovered/broken_recovered/`:
- `broken_repaired.pdn` — native repaired Paint.NET project with exact blend modes
- `broken_layered.ora` — OpenRaster layered archive for Pinta, Krita, and GIMP
- `broken_composite.png` — flattened preview image
- `layer_XX_<name>_<blend>.png` — individual lossless PNG layers
- `broken_thumbnail.png` — carved XML preview thumbnail (if intact)
- `broken_layers_metadata.json` — per-layer recovery and blend-mode audit

### Batch-repair a directory (repaired `.pdn` files only)
```bash
pdn-recover ./corrupted_folder/ --pdn-only -o ./repaired_pdns
```

### Inspect & audit blend modes without writing files
```bash
pdn-recover broken.pdn --inspect --diag
```

### Optional: Clone a specific Paint.NET version's NRBF schema
To target a different Paint.NET version's exact assembly schema, save one blank `.pdn` from that version and pass `--ref`:
```bash
pdn-recover broken.pdn --ref blank_reference.pdn -o ./recovered
```

## Notes & Limitations
- **`.ora` vs. `.pdn` blending:** OpenRaster 0.0.3 does not support Paint.NET's 4 exclusive blend modes (`Reflect`, `Glow`, `Negation`, `Xor`) and uses SVG alpha compositing rules, so `.ora` previews may differ visually from Paint.NET. Open `*_repaired.pdn` directly in Paint.NET for identical rendering.
- **Unrecoverable pixel regions:** Missing or zeroed GZip strips are padded with transparent pixels so the rest of the canvas remains intact and editable.

## Development & Tests
```bash
pip install -e ".[dev]"
pytest
```

## License
MIT License. *Paint.NET is a trademark of dotPDN LLC; this project is an independent open-source recovery utility.*
