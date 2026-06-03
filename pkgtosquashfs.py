#!/usr/bin/env python3
"""
pkgtosquashfs.py

Extract a PlayStation 3 PSN .pkg file to an RPCS3 /dev_hdd0 directory
structure, then pack it into a squashfs image.

Implements native PS3 PKG decryption matching RPCS3's unpkg.cpp:
  PKG_RELEASE_TYPE_RELEASE (0x8000) → AES-128-CTR (PKG_AES_KEY / PKG_AES_KEY_IDU)
  PKG_RELEASE_TYPE_DEBUG   (0x0000) → SHA1 stream cipher keyed by qa_digest

Keys from rpcs3/Crypto/key_vault.h; struct layouts from rpcs3/Crypto/unpkg.h.

Dependencies:
  pip install pycryptodome
  apt install squashfs-tools
"""

import argparse
import hashlib
import logging
import os
import shutil
import struct
import subprocess
import sys
import tempfile

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
log = logging.getLogger(__name__)

CHUNK_SIZE = 20 * 1024 * 1024  # 20 MB


# ──────────────────────────────────────────────────────────────────
# PS3 PKG extractor
# ──────────────────────────────────────────────────────────────────

class PS3PKGExtractor:
    """
    Pure-Python PS3 PKG extractor.

    Cipher selection matches rpcs3/Crypto/unpkg.cpp decrypt():
      pkg_type == PKG_RELEASE_TYPE_DEBUG   (0x0000) → SHA1 stream cipher
      pkg_type == PKG_RELEASE_TYPE_RELEASE (0x8000) → AES-128-CTR

    Keys from rpcs3/Crypto/key_vault.h.
    Struct layouts from rpcs3/Crypto/unpkg.h (PKGHeader / PKGEntry).
    """

    # rpcs3/Crypto/key_vault.h
    PKG_AES_KEY     = bytes.fromhex("2e7b71d7c9c9a14ea3221f188828b8f8")
    PKG_AES_KEY_IDU = bytes.fromhex("5db911e6b7e50a7d321538fd7c66f17b")
    PKG_AES_KEY2    = bytes.fromhex("07f2c68290b50d2c33818d709b60e62b")  # PSP/PSVita entries

    PKG_MAGIC              = b"\x7f\x50\x4b\x47"
    PKG_RELEASE_TYPE_DEBUG   = 0x0000
    PKG_RELEASE_TYPE_RELEASE = 0x8000
    PKG_PLATFORM_PS3     = 0x0001
    PKG_PLATFORM_PSP     = 0x0002   # PSP_PSVITA
    PKG_ENTRY_FOLDER     = 4        # PKG_FILE_ENTRY_FOLDER
    PKG_FILE_ENTRY_PSP   = 0x10000000

    # content_type values (rpcs3/Crypto/unpkg.h PKG_CONTENT_TYPE_*)
    PKG_CONTENT_TYPE_GAME_DATA = 0x04
    PKG_CONTENT_TYPE_GAME_EXEC = 0x05
    PKG_CONTENT_TYPE_THEME     = 0x09
    PKG_CONTENT_TYPE_LICENSE   = 0x0B

    def __init__(self, pkg_path: str):
        self.pkg_path     = pkg_path
        self._dec_key     = None  # set by _resolve_key() for retail PKGs
        self.content_type = None  # filled by _parse_metadata()
        self.install_dir  = None  # may be overridden by metadata packet 0xA
        self._parse_header()
        self._parse_metadata()

    # ── Header parsing ──────────────────────────────────────────────

    def _parse_header(self):
        """Read PKGHeader (rpcs3/Crypto/unpkg.h).

        Byte offsets (hex):
          0x00  pkg_magic    le_t<u32>
          0x04  pkg_type     be_t<u16>  0x0000=debug, 0x8000=retail
          0x06  pkg_platform be_t<u16>  0x0001=PS3, 0x0002=PSP/PSVita
          0x08  meta_offset  be_t<u32>
          0x0C  meta_count   be_t<u32>
          0x10  meta_size    be_t<u32>
          0x14  file_count   be_t<u32>
          0x18  pkg_size     be_t<u64>
          0x20  data_offset  be_t<u64>
          0x28  data_size    be_t<u64>
          0x30  title_id     char[48]   (full content_id)
          0x60  qa_digest[2] be_t<u64>[2]  ← debug cipher seed
          0x70  klicensee    be_t<u128>    ← AES-CTR initial counter
        """
        with open(self.pkg_path, "rb") as f:
            magic = f.read(4)
            if magic != self.PKG_MAGIC:
                raise ValueError(
                    f"Not a PS3 PKG (bad magic {magic.hex()}): {self.pkg_path}"
                )

            self.pkg_type, self.pkg_platform = struct.unpack(">HH", f.read(4))
            _m_off, _m_cnt, _m_sz, self.file_count = struct.unpack(">IIII", f.read(16))
            self.pkg_size_hdr = struct.unpack(">Q", f.read(8))[0]
            self.data_offset  = struct.unpack(">Q", f.read(8))[0]
            self.data_size    = struct.unpack(">Q", f.read(8))[0]
            self.content_id   = f.read(48).decode("utf-8", errors="ignore").rstrip("\x00")

            # qa_digest at 0x60 (seed for the debug SHA1 cipher)
            f.seek(0x60)
            qa = f.read(16)
            self._qa0 = qa[0:8]   # qa_digest[0] as raw big-endian bytes
            self._qa1 = qa[8:16]  # qa_digest[1]

            # klicensee at 0x70 (initial AES-CTR counter for retail PKGs)
            self.ctr_base = int.from_bytes(f.read(16), "big")

        is_dbg = self.pkg_type == self.PKG_RELEASE_TYPE_DEBUG
        log.info("content_id  : %s", self.content_id)
        log.info("file_count  : %d", self.file_count)
        log.info("data_offset : 0x%X", self.data_offset)
        log.info("pkg_type    : 0x%04X (%s)", self.pkg_type,
                 "debug/SHA1" if is_dbg else "retail/AES-CTR")

        # install_dir defaults to 9-byte title_id (offset 55 in PKG header = offset 7 in content_id)
        self.install_dir = self.content_id[7:16] if len(self.content_id) >= 16 else ""

    def _parse_metadata(self):
        """Read PKG metadata packets to get content_type and optional custom install_dir.

        Mirrors rpcs3/Crypto/unpkg.cpp read_metadata():
          packet 0x2 → content_type
          packet 0xA → custom install_dir (DLC override, skips first 8 bytes)
        """
        with open(self.pkg_path, "rb") as f:
            f.seek(0x08)
            meta_offset, meta_count = struct.unpack(">II", f.read(8))[:2]
            f.seek(meta_offset)
            for _ in range(meta_count):
                pid, psize = struct.unpack(">II", f.read(8))
                data = f.read(psize)
                if pid == 0x2 and psize == 4:
                    self.content_type = struct.unpack(">I", data)[0]
                elif pid == 0xA and psize > 8:
                    self.install_dir = data[8:].rstrip(b"\x00").decode("utf-8", errors="replace")

        LABELS = {self.PKG_CONTENT_TYPE_GAME_DATA: "GAME_DATA",
                  self.PKG_CONTENT_TYPE_GAME_EXEC: "GAME_EXEC",
                  self.PKG_CONTENT_TYPE_THEME:     "THEME",
                  self.PKG_CONTENT_TYPE_LICENSE:   "LICENSE"}
        label = LABELS.get(self.content_type, f"0x{self.content_type:02X}" if self.content_type else "?")
        log.info("content_type: %s  install_dir: %s", label, self.install_dir)

    # ── Debug cipher ─────────────────────────────────────────────────

    def _decrypt_debug(self, rel_off: int, size: int) -> bytes:
        """
        SHA1 stream cipher for PKG_RELEASE_TYPE_DEBUG (0x0000).
        Matches rpcs3/Crypto/unpkg.cpp decrypt() debug branch:
          For each 16-byte block i at absolute position (rel_off//16 + i):
            sha1_in = qa0||qa0||qa1||qa1 || 0x00*24 || counter.to_bytes(8)
            keystream = SHA1(sha1_in)[:16]
            block ^= keystream
        """
        if size == 0:
            return b""

        blk_start  = rel_off & ~15
        lead       = rel_off - blk_start
        rd_size    = (lead + size + 15) & ~15
        block_base = rel_off >> 4          # == rel_off // 16

        with open(self.pkg_path, "rb") as f:
            f.seek(self.data_offset + blk_start)
            buf = bytearray(f.read(rd_size))

        for i in range(rd_size >> 4):
            ctr    = block_base + i
            sha_in = (self._qa0 + self._qa0 +
                      self._qa1 + self._qa1 +
                      b"\x00" * 24 +
                      ctr.to_bytes(8, "big"))
            ks = hashlib.sha1(sha_in).digest()   # 20 bytes; use first 16
            base = i << 4
            for j in range(min(16, rd_size - base)):
                buf[base + j] ^= ks[j]

        return bytes(buf[lead : lead + size])

    # ── Retail AES-CTR cipher ─────────────────────────────────────────

    def _decrypt_aes(self, rel_off: int, size: int) -> bytes:
        """
        AES-128-CTR for PKG_RELEASE_TYPE_RELEASE (0x8000).
        Counter for absolute block N = klicensee + N.
        Matches rpcs3/Crypto/unpkg.cpp decrypt() retail branch.
        Uses PyCryptodome native CTR mode for C-speed throughput.
        """
        if size == 0:
            return b""

        from Crypto.Cipher import AES

        blk_start = rel_off & ~15
        lead      = rel_off - blk_start
        rd_size   = (lead + size + 15) & ~15

        ctr = self.ctr_base + (blk_start >> 4)

        with open(self.pkg_path, "rb") as f:
            f.seek(self.data_offset + blk_start)
            enc = f.read(rd_size)

        cipher = AES.new(self._dec_key, AES.MODE_CTR,
                         initial_value=ctr.to_bytes(16, "big"), nonce=b"")
        out = cipher.decrypt(enc)

        return out[lead : lead + size]

    # ── Unified entry point ──────────────────────────────────────────

    def _decrypt(self, rel_off: int, size: int) -> bytes:
        """Decrypt using the cipher/key already selected in extract()."""
        if self.pkg_type == self.PKG_RELEASE_TYPE_DEBUG:
            return self._decrypt_debug(rel_off, size)
        return self._decrypt_aes(rel_off, size)

    # ── Entry-table parsing ──────────────────────────────────────────

    def _entry_table_key(self) -> bytes | None:
        """
        Key used to decrypt the PKGEntry table (retail PKGs only).
        PSP_PSVITA platform always uses PKG_AES_KEY2 for the entry table
        (mirrors rpcs3/Crypto/unpkg.cpp read_entries()).
        """
        if self.pkg_platform == self.PKG_PLATFORM_PSP:
            return self.PKG_AES_KEY2
        return self._dec_key

    def _parse_entries(self) -> list:
        """
        Decrypt and parse the PKGEntry table.
        PKGEntry layout (all big-endian, 32 bytes):
          +0x00  name_offset  u32
          +0x04  name_size    u32
          +0x08  file_offset  u64
          +0x10  file_size    u64
          +0x18  type         u32
          +0x1C  pad          u32
        Validation mirrors rpcs3/Crypto/unpkg.cpp read_entries().
        """
        if self.file_count == 0 or self.file_count > 100_000:
            raise RuntimeError(f"Implausible file_count={self.file_count}")

        table_size = self.file_count * 32

        if self.pkg_type == self.PKG_RELEASE_TYPE_DEBUG:
            raw = self._decrypt_debug(0, table_size)
        else:
            raw = self._decrypt_aes_with_key(self._entry_table_key(), 0, table_size)

        fsz     = self.data_size
        entries = []
        for i in range(self.file_count):
            o = i * 32
            name_offset, name_size = struct.unpack(">II", raw[o     : o + 8 ])
            file_offset, file_size = struct.unpack(">QQ", raw[o + 8 : o + 24])
            entry_type, _          = struct.unpack(">II", raw[o + 24: o + 32])

            if name_size > 256:
                raise RuntimeError(
                    f"Entry {i}: name_size {name_size} > PKG_MAX_FILENAME_SIZE"
                )
            if name_size and (fsz < name_size or fsz - name_size < name_offset):
                raise RuntimeError(f"Entry {i}: name extends beyond data_size")
            if file_size and (fsz < file_size or fsz - file_size < file_offset):
                raise RuntimeError(f"Entry {i}: file extends beyond data_size")

            entries.append(dict(
                name_offset=name_offset,
                name_size=name_size,
                file_offset=file_offset,
                file_size=file_size,
                type=entry_type,
            ))
        return entries

    def _decrypt_aes_with_key(self, key: bytes, rel_off: int, size: int) -> bytes:
        """AES-CTR decrypt with an explicit key (self._dec_key override)."""
        saved = self._dec_key
        self._dec_key = key
        result = self._decrypt_aes(rel_off, size)
        self._dec_key = saved
        return result

    def _file_key(self, entry_type: int) -> bytes:
        """
        Select the AES key for file-data decryption based on entry type flags.
        PKG_FILE_ENTRY_PSP (0x10000000) entries use PKG_AES_KEY2.
        All others use m_dec_key (set by _resolve_retail_key).
        """
        if entry_type & self.PKG_FILE_ENTRY_PSP:
            return self.PKG_AES_KEY2
        return self._dec_key

    # ── Key resolution (retail only) ─────────────────────────────────

    def _resolve_retail_key(self):
        """
        Set self._dec_key for retail PKGs (mirrors RPCS3 set_decryption_key).

        PSP_PSVITA platform: entry table uses PKG_AES_KEY2; m_dec_key is set to
        PKG_AES_KEY (RPCS3 always uses PKG_AES_KEY for non-PSP file data on this
        platform).  Validation is based on entry table decryption via PKG_AES_KEY2.

        PS3 platform: tries PKG_AES_KEY, then PKG_AES_KEY_IDU.
        """
        if self.pkg_platform == self.PKG_PLATFORM_PSP:
            # Entry table always decrypted with PKG_AES_KEY2 for PSP_PSVITA
            self._dec_key = self.PKG_AES_KEY
            self._parse_entries()          # validates with PKG_AES_KEY2 (entry_table_key)
            log.info("Platform     : PSP/PSVita (entry key=PKG_AES_KEY2)")
            return

        for key in (self.PKG_AES_KEY, self.PKG_AES_KEY_IDU):
            self._dec_key = key
            try:
                self._parse_entries()
                log.info("AES key      : %s", key.hex())
                return
            except RuntimeError:
                continue
        raise RuntimeError(
            "PKG decryption failed with both PKG_AES_KEY and PKG_AES_KEY_IDU."
        )

    # ── Public extraction API ────────────────────────────────────────

    PKG_FILE_ENTRY_OVERWRITE = 0x80000000

    def extract(self, output_dir: str) -> None:
        """Decrypt and extract all PKG contents into output_dir.

        Per-entry PKG_FILE_ENTRY_OVERWRITE (0x80000000) flag controls conflicts:
        if a file already exists and the entry lacks this flag it is skipped,
        matching rpcs3/Crypto/unpkg.cpp fill_data() / is_dominating() logic.
        """
        os.makedirs(output_dir, exist_ok=True)

        if self.pkg_type == self.PKG_RELEASE_TYPE_RELEASE:
            self._resolve_retail_key()
        elif self.pkg_type != self.PKG_RELEASE_TYPE_DEBUG:
            raise RuntimeError(
                f"Unknown pkg_type 0x{self.pkg_type:04X} — cannot decrypt."
            )

        entries = self._parse_entries()
        log.info("Extracting %d entries …", len(entries))

        for idx, entry in enumerate(entries):
            if entry["name_size"] == 0:
                continue

            # Decrypt filename with the same key used for file data
            if self.pkg_type == self.PKG_RELEASE_TYPE_DEBUG:
                raw_name = self._decrypt_debug(entry["name_offset"], entry["name_size"])
            else:
                fkey_name = self._file_key(entry["type"])
                raw_name = self._decrypt_aes_with_key(fkey_name, entry["name_offset"], entry["name_size"])

            name = (raw_name.rstrip(b"\x00").decode("utf-8", errors="replace")
                    or f"file_{idx:04d}")

            is_dir = (entry["type"] & 0xFF) == self.PKG_ENTRY_FOLDER
            dest   = os.path.join(output_dir, *name.replace("\\", "/").split("/"))

            if is_dir:
                os.makedirs(dest, exist_ok=True)
                log.debug("  [dir]  %s", name)
                continue

            parent = os.path.dirname(dest)
            if parent:
                os.makedirs(parent, exist_ok=True)

            if os.path.exists(dest) and not (entry["type"] & self.PKG_FILE_ENTRY_OVERWRITE):
                log.debug("  [skip] %-40s  (exists, no OVERWRITE flag)", name)
                continue

            log.debug("  [file] %-40s  %d B", name, entry["file_size"])

            rel       = entry["file_offset"]
            remaining = entry["file_size"]

            # Choose decryption for file data
            if self.pkg_type == self.PKG_RELEASE_TYPE_DEBUG:
                decrypt_fn = lambda off, sz: self._decrypt_debug(off, sz)
            else:
                fkey = self._file_key(entry["type"])
                decrypt_fn = lambda off, sz, k=fkey: self._decrypt_aes_with_key(k, off, sz)

            with open(dest, "wb") as fout:
                written = 0
                while written < remaining:
                    sz = min(CHUNK_SIZE, remaining - written)
                    fout.write(decrypt_fn(rel + written, sz))
                    written += sz

        log.info("Extraction complete → %s", output_dir)


# ──────────────────────────────────────────────────────────────────
# Content-ID / title-ID helpers
# ──────────────────────────────────────────────────────────────────

def _title_id_from_content_id(content_id: str) -> str:
    """
    Parse title ID from PS3 content ID.
    Format: XX####-TITLEID_##-UNIQUEID  →  TITLEID
    """
    parts = content_id.split("-")
    if len(parts) >= 2:
        return parts[1].split("_")[0]
    return ""


def copy_edat_files(source_dir: str, exdata_dir: str) -> None:
    """Copy .edat files from source_dir into the RPCS3 exdata folder."""
    os.makedirs(exdata_dir, exist_ok=True)
    for filename in sorted(os.listdir(source_dir)):
        if not filename.lower().endswith(".edat"):
            continue
        src = os.path.join(source_dir, filename)
        if not os.path.isfile(src):
            continue
        dst = os.path.join(exdata_dir, filename)
        shutil.copy2(src, dst)
        log.debug("Copied %s to %s", src, dst)


# ──────────────────────────────────────────────────────────────────
# dev_hdd0 layout builder
# ──────────────────────────────────────────────────────────────────

def build_dev_hdd0(pkg_paths: list, hdd0_root: str,
                   rap_dir: str | None = None) -> str:
    """
    Extract one or more PKGs into an RPCS3 dev_hdd0 tree.

    Install paths mirror rpcs3/Crypto/unpkg.cpp set_install_path():
      GAME_EXEC / GAME_DATA (and default) → dev_hdd0/game/<install_dir>/
      LICENSE (0x0B)                       → dev_hdd0/home/00000001/exdata/
      THEME   (0x09)                       → dev_hdd0/theme/

    File conflicts resolved per-entry via PKG_FILE_ENTRY_OVERWRITE flag.

    rap_dir: optional directory containing .rap and .edat files that will be copied
    into dev_hdd0/home/00000001/exdata/.

    Returns the install_dir (title_id) of the first non-LICENSE PKG.
    """
    exdata = os.path.join(hdd0_root, "home", "00000001", "exdata")
    install_dir = None

    for pkg_path in pkg_paths:
        extractor = PS3PKGExtractor(pkg_path)
        ct = extractor.content_type

        if ct == PS3PKGExtractor.PKG_CONTENT_TYPE_LICENSE:
            dest = exdata
            log.info("[%s] Installing to dev_hdd0/home/00000001/exdata/ (LICENSE)",
                     os.path.basename(pkg_path))
        elif ct == PS3PKGExtractor.PKG_CONTENT_TYPE_THEME:
            dest = os.path.join(hdd0_root, "theme", extractor.install_dir or "")
            log.info("[%s] Installing to dev_hdd0/theme/%s/ (THEME)",
                     os.path.basename(pkg_path), extractor.install_dir or "")
        else:
            idir = extractor.install_dir or _title_id_from_content_id(extractor.content_id) or "UNKNOWN"
            dest = os.path.join(hdd0_root, "game", idir)
            log.info("[%s] Installing to dev_hdd0/game/%s/",
                     os.path.basename(pkg_path), idir)
            if install_dir is None:
                install_dir = idir

        extractor.extract(dest)

        if rap_dir:
            rap_src = os.path.join(rap_dir, f"{extractor.content_id}.rap")
            if os.path.isfile(rap_src):
                os.makedirs(exdata, exist_ok=True)
                shutil.copy2(rap_src, os.path.join(exdata, f"{extractor.content_id}.rap"))
                log.debug("RAP copied: %s", extractor.content_id)

    if rap_dir:
        copy_edat_files(rap_dir, exdata)

    return install_dir or "UNKNOWN"


# ──────────────────────────────────────────────────────────────────
# Squashfs creation
# ──────────────────────────────────────────────────────────────────

def create_squashfs(source_dir: str, output_image: str,
                    compression: str = "zstd",
                    zstd_level: int | None = None,
                    extra_args: list | None = None):
    """Run mksquashfs to pack source_dir into output_image."""
    cmd = [
        "mksquashfs", source_dir, output_image,
        "-comp", compression,
        "-noappend",
        "-no-progress",
    ]
    if compression == "zstd" and zstd_level is not None:
        cmd += ["-Xcompression-level", str(zstd_level)]
    if extra_args:
        cmd.extend(extra_args)

    log.info("Running: %s", " ".join(cmd))
    subprocess.run(cmd, check=True)
    size_mb = os.path.getsize(output_image) / (1024 ** 2)
    log.info("Squashfs image: %s (%.1f MB)", output_image, size_mb)


# ──────────────────────────────────────────────────────────────────
# CLI
# ──────────────────────────────────────────────────────────────────

def parse_args():
    p = argparse.ArgumentParser(
        description=(
            "Extract a PS3 PSN .pkg to an RPCS3 /dev_hdd0 structure "
            "and create a squashfs image."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s game.pkg -o game.sqfs
  %(prog)s full.pkg crack.pkg -o game.sqfs
  %(prog)s game.pkg -o game.sqfs --zstd-level 19
  %(prog)s game.pkg -o game.sqfs --compression xz
  %(prog)s game.pkg -o game.sqfs --keep-hdd0 /tmp/myhdd0
  %(prog)s game.pkg --hdd0-only --keep-hdd0 /tmp/myhdd0
        """,
    )
    p.add_argument("pkg", nargs="+",
                   help="Input PS3 .pkg file(s); multiple PKGs are merged into one image")
    p.add_argument("-o", "--output", metavar="SQFS",
                   help="Output squashfs image path (.sqfs)")
    p.add_argument(
        "--compression", "-c",
        default="zstd",
        choices=["gzip", "lzo", "lz4", "xz", "zstd"],
        help="Squashfs compression algorithm (default: zstd)",
    )
    p.add_argument(
        "--zstd-level",
        type=int, metavar="N",
        help="Zstd compression level 1-22 (default: mksquashfs default); "
             "ignored when --compression is not zstd",
    )
    p.add_argument(
        "--keep-hdd0", metavar="DIR",
        help="Also keep the dev_hdd0 tree in this directory",
    )
    p.add_argument(
        "--rap-dir", metavar="DIR",
        help="Directory containing .rap and .edat files to include in dev_hdd0/home/00000001/exdata/",
    )
    p.add_argument(
        "--hdd0-only", action="store_true",
        help="Only build the dev_hdd0 tree (no squashfs); requires --keep-hdd0",
    )
    p.add_argument(
        "--mksquashfs-args", metavar="ARGS",
        help="Extra arguments passed verbatim to mksquashfs (quoted string)",
    )
    p.add_argument("-v", "--verbose", action="store_true", help="Debug logging")
    return p.parse_args()


def main():
    args = parse_args()

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    for p in args.pkg:
        if not os.path.isfile(p):
            log.error("PKG file not found: %s", p)
            sys.exit(1)

    if args.hdd0_only and not args.keep_hdd0:
        log.error("--hdd0-only requires --keep-hdd0 DIR")
        sys.exit(1)

    if not args.hdd0_only and not args.output:
        log.error("Output squashfs path required (use -o OUTPUT), "
                  "or use --hdd0-only with --keep-hdd0 DIR")
        sys.exit(1)

    if not args.hdd0_only and shutil.which("mksquashfs") is None:
        log.error("mksquashfs not found; install squashfs-tools")
        sys.exit(1)

    try:
        from Crypto.Cipher import AES  # noqa: F401
    except ImportError:
        log.error("pycryptodome not installed; run: pip install pycryptodome")
        sys.exit(1)

    zstd_level = args.zstd_level
    if zstd_level is not None and not 1 <= zstd_level <= 22:
        log.error("--zstd-level must be between 1 and 22")
        sys.exit(1)

    extra_mksq = args.mksquashfs_args.split() if args.mksquashfs_args else None

    if args.rap_dir and not os.path.isdir(args.rap_dir):
        log.error("RAP directory not found: %s", args.rap_dir)
        sys.exit(1)

    if args.keep_hdd0:
        # keep_hdd0 stores the raw dev_hdd0 tree (useful for inspection)
        hdd0_root = os.path.abspath(args.keep_hdd0)
        os.makedirs(hdd0_root, exist_ok=True)
        install_dir = build_dev_hdd0(args.pkg, hdd0_root, args.rap_dir)
        log.info("dev_hdd0 tree saved to %s", hdd0_root)

        if not args.hdd0_only:
            # squashfs root → dev_hdd0/ → game/ …
            sqfs_parent = os.path.dirname(hdd0_root)
            create_squashfs(sqfs_parent, args.output, args.compression,
                            zstd_level, extra_mksq)
    else:
        with tempfile.TemporaryDirectory(prefix="pkgtosquashfs_") as tmp:
            dev_hdd0    = os.path.join(tmp, "dev_hdd0")
            install_dir = build_dev_hdd0(args.pkg, dev_hdd0, args.rap_dir)
            create_squashfs(tmp, args.output, args.compression,
                            zstd_level, extra_mksq)

    log.info("Done. Installed as dev_hdd0/game/%s", install_dir)
    if not args.hdd0_only and args.output:
        log.info("Squashfs image : %s", args.output)


if __name__ == "__main__":
    main()
