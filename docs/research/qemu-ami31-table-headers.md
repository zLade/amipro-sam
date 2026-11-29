# Ami Pro 3.1 table headers after Save As

This experiment extends [RE-TBL-01](executable-format-re.md#re-tbl-01--table-dimensions-and-definition-shape) with an editor observation and a separate test of the bundled conversion filters.

## Editor observation

The English Ami Pro 3.1 release from the match-verified eight-floppy set ran under French Windows 3.11 in a dedicated QEMU 11.1.0 guest (TCG, 486, 16 MB, VGA). The installed `AMIPRO.EXE` matched the SHA-256 in the [module inventory](module-manifest.json). Ami Pro reported that the printer driver was unavailable and used screen formatting.

The input was the vendor-supplied invoice sample from the installation media, SHA-256 `40704f7f4ab805731a2aa0e734491310bcaf90d5440c563feebec4bee35dc822`. The procedure was to open it in the editor, use Save As with the default Ami Pro file type, close it, and reopen the newly saved copy. The reopened document displayed the invoice and its table. The copy extracted from the stopped guest had SHA-256 `e85f398310c80044f038a2ba87dfdf3acadc01469e305e6440a99fbc4bb7cfb4`.

The comparison read the numeric line after each tab-indented outer `[tbl]` marker and compared the resulting vectors as a multiset. Both inputs to the comparison contained two vectors of nine integers. Both vectors matched exactly, including `43 43` in positions 7 and 8. Their order in the file was reversed after Save As. This establishes preservation in this example. The meanings of positions 7 and 8 and the editor's native serializer address remain open.

## Conversion filter probe

The local probe executed the verified W4W filter binaries in Unicorn x86-16 with internal NE relocations applied to synthetic selectors. The reader ran to its far return. The writer used a synthetic table record, collected its bytes at the stream boundary `0002:013A`, and stopped before the row loop at `0001:7D1A`.

| Module | Entry and call path | Observation |
|---|---|---|
| W4W33F | `0001:978A → 02D4 → 0C8A` | Field selection counts individual ASCII spaces. The subsequent decimal parser skips spaces and tabs and accepts a sign. With `3  2`, indexes 1 and 2 both return 2. With `3<TAB>2`, index 1 returns zero. For `+65537`, the result consumed in AX is 1. |
| W4W33T | `0001:7C30 → 9584 / 966C → 9774` | A synthetic record with 3 rows, 2 columns and default column width 1440 emits the seven values `3 2 286 86 1440 86 1`. Values `0xFFFF` and `0x8000` emit `65535` and `32768` respectively. |

The writer probe exercises the header prefix. The QEMU result exercises the editor's Save As workflow. Neither establishes the editor's acceptance rules for noncanonical delimiters or the behavior of other documents.
