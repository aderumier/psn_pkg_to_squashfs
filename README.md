# pkgtosquashfs

`pkgtosquashfs.py` extracts PlayStation 3 PSN `.pkg` files into an RPCS3-style `dev_hdd0` directory layout and packages the result into a SquashFS image.

## Features

- Decrypts PS3 PKG files using RPCS3-compatible logic
- Supports retail (`AES-CTR`) and debug (`SHA1` stream cipher) PKG formats
- Builds `dev_hdd0/game/...`, `dev_hdd0/theme/...`, and `dev_hdd0/home/00000001/exdata/` structures
- Packs the extracted tree into a SquashFS image via `mksquashfs`
- Optionally preserves the extracted `dev_hdd0` tree

## Requirements

- Python 3
- `pycryptodome`
- `squashfs-tools` (for `mksquashfs`)

## Installation

```bash
pip install pycryptodome
sudo apt install squashfs-tools
```

## Usage

```bash
./pkgtosquashfs.py game.pkg -o game.squashfs
```

### Multiple packages, RAP, and EDAT

- Pass multiple PKG files on the command line to merge base game + DLC into one image:
  ```bash
  ./pkgtosquashfs.py base.pkg dlc.pkg -o game.squashfs
  ```
- Use `--rap-dir DIR` to include DRM license files:
  - `.rap` files are matched by content ID — only the RAP whose filename matches the extracted PKG's content ID is copied (e.g. `EP0000-BLUS00000_00-EXAMPLE0000000.rap`)
  - `.edat` files are copied wholesale from the directory
  - All files land in `dev_hdd0/home/00000001/exdata/`
  ```bash
  ./pkgtosquashfs.py game.pkg -o game.squashfs --rap-dir /path/to/raps
  ./pkgtosquashfs.py game.pkg dlc.pkg -o game.squashfs --rap-dir /path/to/raps
  ```
- If you want to keep the extracted `dev_hdd0` tree for manual inspection, use `--keep-hdd0 DIR`.

### Options

- `-o, --output SQFS` : output squashfs image path
- `--compression {gzip,lzo,lz4,xz,zstd}` : squashfs compression (default: `zstd`)
- `--zstd-level N` : zstd compression level 1-22
- `--keep-hdd0 DIR` : keep the extracted `dev_hdd0` tree in `DIR`
- `--rap-dir DIR` : include `.rap` and `.edat` files from this directory
- `--hdd0-only` : only build `dev_hdd0`, do not create a squashfs image
- `--mksquashfs-args ARGS` : extra arguments passed to `mksquashfs`
- `-v, --verbose` : enable debug logging

## Examples

```bash
./pkgtosquashfs.py game.pkg -o game.squashfs
./pkgtosquashfs.py game.pkg crack.pkg -o game.squashfs
./pkgtosquashfs.py game.pkg -o game.squashfs --compression xz
./pkgtosquashfs.py game.pkg -o game.squashfs --keep-hdd0 /tmp/myhdd0
./pkgtosquashfs.py game.pkg --hdd0-only --keep-hdd0 /tmp/myhdd0

# Include RAP license matched by content ID + any EDAT files from the same dir
./pkgtosquashfs.py game.pkg -o game.squashfs --rap-dir ~/licenses

# Base game + DLC + RAP/EDAT licenses
./pkgtosquashfs.py base.pkg dlc1.pkg dlc2.pkg -o game.squashfs --rap-dir ~/licenses
```
