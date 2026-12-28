"""Private Cygwin formatter with the same Android-compatible flags as Swift."""
import os
import struct
from pathlib import Path, PureWindowsPath

FEATURES = 'none,has_journal,extent,filetype,dir_index,sparse_super,large_file,extra_isize'
TOOLS = ('mke2fs.exe', 'dumpe2fs.exe', 'debugfs.exe')
DLLS = ('cygwin1.dll', 'cygblkid-1.dll', 'cygcom_err-2.dll', 'cyge2p-2.dll',
        'cygext2fs-2.dll', 'cyggcc_s-seh-1.dll', 'cygiconv-2.dll',
        'cygintl-8.dll', 'cygss-2.dll', 'cyguuid-1.dll')


def cygwin_path(path: Path) -> str:
    """Use drive paths rather than Cygwin's installation-specific mount table."""
    windows = PureWindowsPath(path)
    if not windows.is_absolute():
        windows = PureWindowsPath(Path(path).resolve())
    if len(windows.drive) != 2 or windows.drive[1] != ':':
        raise ValueError('Image tools require a local Windows drive path (not UNC)')
    return '/cygdrive/' + windows.drive[0].lower() + '/' + '/'.join(windows.parts[1:])


def validate_tools(runtime_dir: Path) -> None:
    root = runtime_dir / 'ext4'
    required = [root / 'bin' / name for name in (*TOOLS, *DLLS)]
    required.append(root / 'etc/mke2fs.conf')
    if any(not path.is_file() for path in required):
        raise RuntimeError('Windows image tools are missing; run python scripts/runtime/windows_image_tools.py')


def make_ext4(runtime_dir: Path, image: Path, label: str, blocks: int,
              tree: Path | None = None, *, run) -> None:
    validate_tools(runtime_dir)
    if blocks <= 0:
        raise ValueError('ext4 block count must be positive')
    root = runtime_dir / 'ext4'
    argv = [str(root / 'bin/mke2fs.exe'), '-q', '-F', '-t', 'ext4', '-b', '4096',
            '-m', '0', '-O', FEATURES, '-E', 'root_owner=0:0', '-L', label]
    if tree is not None:
        argv += ['-d', cygwin_path(tree)]
    argv += [cygwin_path(image), str(blocks)]
    env = os.environ.copy()
    env.update(MKE2FS_CONFIG=cygwin_path(root / 'etc/mke2fs.conf'), LC_ALL='C.UTF-8')
    run(argv, env=env)
    if tree is not None:
        publish_guest_tree(image)


def publish_guest_tree(image: Path) -> None:
    """Make a populated tree readable by Android apps.

    Cygwin mke2fs -d writes this PC's files as uid/gid 1001 mode 0770. Guest
    apps such as navigation are not in that group, so they see the files as
    missing. Root ownership and world-readable modes match root_owner=0:0.
    """
    with image.open('r+b') as handle:
        _normalize_ext4(handle)


def _normalize_ext4(handle) -> None:
    def read_at(offset: int, size: int) -> bytes:
        handle.seek(offset)
        data = handle.read(size)
        if len(data) != size:
            raise ValueError('Truncated ext4 image.')
        return data

    def write_at(offset: int, data: bytes) -> None:
        handle.seek(offset)
        handle.write(data)

    header = read_at(1024, 1024)
    if header[0x38:0x3A] != b'\x53\xef':
        raise ValueError('Populated image is not ext4.')
    block_size = 1024 << struct.unpack_from('<I', header, 0x18)[0]
    inode_size = struct.unpack_from('<H', header, 0x58)[0] or 128
    inodes_per_group = struct.unpack_from('<I', header, 0x28)[0]
    blocks_per_group = struct.unpack_from('<I', header, 0x20)[0]
    incompat = struct.unpack_from('<I', header, 0x60)[0]
    desc_size = struct.unpack_from('<H', header, 0xFE)[0] if incompat & 0x80 else 32
    block_count = struct.unpack_from('<I', header, 0x04)[0]
    groups = (block_count + blocks_per_group - 1) // blocks_per_group
    gdt_block = 2 if block_size == 1024 else 1
    gdt = read_at(gdt_block * block_size, groups * desc_size)
    tables = []
    for group in range(groups):
        entry = group * desc_size
        table = struct.unpack_from('<I', gdt, entry + 8)[0]
        if desc_size >= 64:
            table |= struct.unpack_from('<I', gdt, entry + 0x28)[0] << 32
        tables.append(table)

    def inode_offset(number: int) -> int:
        group, index = divmod(number - 1, inodes_per_group)
        return tables[group] * block_size + index * inode_size

    def read_inode(number: int) -> bytes:
        return read_at(inode_offset(number), inode_size)

    def extent_ranges(node: bytes, depth: int) -> list[tuple[int, int]]:
        magic, entries, _max, node_depth = struct.unpack_from('<HHHH', node, 0)
        if magic != 0xF30A or node_depth != depth:
            raise ValueError('Unsupported ext4 extent tree in populated image.')
        ranges = []
        if depth == 0:
            for index in range(entries):
                _logical, length, start_hi, start_lo = struct.unpack_from('<IHHI', node, 12 + index * 12)
                ranges.append(((start_hi << 32) | start_lo, length & 0x7FFF))
            return ranges
        for index in range(entries):
            _logical, leaf_lo, leaf_hi, _unused = struct.unpack_from('<IIHH', node, 12 + index * 12)
            leaf = (leaf_hi << 32) | leaf_lo
            ranges.extend(extent_ranges(read_at(leaf * block_size, block_size), depth - 1))
        return ranges

    def inode_bytes(inode: bytes) -> bytes:
        flags = struct.unpack_from('<I', inode, 0x20)[0]
        size = struct.unpack_from('<I', inode, 0x04)[0]
        block = inode[0x28:0x28 + 60]
        chunks = []
        if flags & 0x80000:
            depth = struct.unpack_from('<H', block, 6)[0]
            for start, length in extent_ranges(block, depth):
                chunks.append(read_at(start * block_size, length * block_size))
        else:
            for index in range(12):
                start = struct.unpack_from('<I', block, index * 4)[0]
                if start:
                    chunks.append(read_at(start * block_size, block_size))
        return b''.join(chunks)[:size]

    def publish(number: int) -> bytes:
        offset = inode_offset(number)
        inode = bytearray(read_inode(number))
        mode = struct.unpack_from('<H', inode, 0)[0]
        kind = mode & 0xF000
        if kind == 0x4000:
            mode = 0x41ED  # 0755
        elif kind == 0x8000:
            mode = 0x81A4 if not (mode & 0x49) else 0x81ED  # 0644 or 0755
        else:
            return bytes(inode)
        struct.pack_into('<H', inode, 0, mode)
        struct.pack_into('<H', inode, 2, 0)
        struct.pack_into('<H', inode, 0x18, 0)
        write_at(offset, inode)
        return bytes(inode)

    seen = set()

    def walk(number: int) -> None:
        if number in seen:
            return
        seen.add(number)
        inode = publish(number)
        if struct.unpack_from('<H', inode, 0)[0] & 0xF000 != 0x4000:
            return
        blob = inode_bytes(inode)
        cursor = 0
        while cursor + 8 <= len(blob):
            child, rec_len, name_len, _kind = struct.unpack_from('<IHBB', blob, cursor)
            if rec_len < 8:
                break
            name = blob[cursor + 8:cursor + 8 + name_len]
            if child and name not in (b'.', b'..', b'lost+found'):
                walk(child)
            cursor += rec_len

    walk(2)
    handle.flush()
