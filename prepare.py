"""Prepare the sheng 256 GiB / 100 GiB side-by-side build. No device access."""
import argparse
import hashlib
import json
import tomllib
from pathlib import Path

FIRST = 37792512
LAST = 64006911
DATA_GIB = 82
OS = 'macos-27.3-26C5035r'


def once(text, old, new):
    if text.count(old) != 1:
        raise ValueError(f'Upstream input changed at {old!r}')
    return text.replace(old, new)


def protect_layout(src):
    src = once(src, 'static const char wanted[] = "userdata";', '''static const char wanted[] = "unixnu";
  static const char android[] = "userdata";
  uint64_t androidLast = 0;''')
    src = once(src, '    bool match = true;', '''    bool isAndroid = true;
    for (unsigned c = 0; c < sizeof (android); ++c) {
      if (entry[56 + 2 * c] != static_cast<uint8_t> (android[c]) || entry[57 + 2 * c]) {
        isAndroid = false;
        break;
      }
    }
    if (isAndroid) {
      if (androidLast || entryFirst != 3094592ULL) {
        *why = "unexpected Android partition layout";
        return false;
      }
      androidLast = entryLast;
    }
    bool match = true;''')
    src = once(src, '  gRootDiagnostic.first = layout->userdataFirst;', f'''  // Android must still occupy its original start and end directly before the 100 GiB volume.
  if (layout->userdataFirst != {FIRST}ULL || layout->userdataLast != {LAST}ULL ||
      androidLast + 1 != layout->userdataFirst) {{
    *why = "unexpected dual-system layout";
    return false;
  }}
  gRootDiagnostic.first = layout->userdataFirst;''')
    return (src.replace('partition named "userdata"', 'partition named "unixnu"')
            .replace('duplicate userdata partition', 'duplicate unixnu partition')
            .replace('no userdata partition', 'no unixnu partition')
            .replace('userdata first block read', 'unixnu first block read'))


def prepare(device):
    board = device / 'board.toml'
    layout = device / 'drivers/ShengUfs/RootLayout.h'
    storage = device / 'package/SourceStorage.cpp'
    text = once(board.read_text(), '"first_lba" = 3094592', f'"first_lba" = {FIRST}')
    text = once(text, '"last_lba" = 64007162', f'"last_lba" = {LAST}')
    text = once(text, '"data_gib" = 210', f'"data_gib" = {DATA_GIB}')
    text = once(text, '"max_image_bytes" = 202375168', '"max_image_bytes" = 201326592')
    config = tomllib.loads(text)
    profile = config['os_overrides'][OS]
    if config['userdata'] != dict(first_lba=FIRST, last_lba=LAST, lba_bytes=4096):
        raise ValueError('Layout mismatch')
    if (LAST-FIRST+1)*4096 != 100*1024**3 or profile['payload']['runtime']['data_gib'] != DATA_GIB:
        raise ValueError('Incorrect storage size')
    args = profile['payload']['kernel_args']
    if any(a.startswith('data-reset=') for a in args) or not {'touch=4','touch-hid=1','touch-split=1'} <= set(args):
        raise ValueError('Unexpected boot arguments')
    driver = protect_layout(layout.read_text())
    bench = once(storage.read_text(), 'native_ufs_part_find("userdata",', 'native_ufs_part_find("unixnu",')
    bench = bench.replace('ufsbench userdata ', 'ufsbench unixnu ').replace('ufsbench: no userdata', 'ufsbench: no unixnu')
    changes = {board: text, layout: driver, storage: bench}
    for path, content in changes.items():
        path.write_text(content, encoding='utf-8', newline='\n')
    return {str(path.relative_to(device)):hashlib.sha256(path.read_bytes()).hexdigest() for path in changes}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('device', type=Path)
    opts = parser.parse_args()
    print(json.dumps(prepare(opts.device), indent=2))
