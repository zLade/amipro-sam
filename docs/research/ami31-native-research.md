# English Ami Pro 3.1 native research

The [entry index](ami31-editor-index.json) records 207 reviewed entry locations in the English modules, including 18 resolved direct calls for native SAM open and save. Each fingerprint covers up to 16 bytes before relocation. It identifies a location. Behavioral conclusions require the individual observations below. Whole-editor equivalence, editing, undo, typography and pagination remain open.

FileOpen at 0039:0175 reaches the section dispatcher at 000C:06CC. Save at 0039:05EA and SaveAs at 0039:06B4 reach 0037:1C26 and then the native serializer at 003A:1C7B. The serializer uses 003A:0BF5 for strings and 003A:0CD6 for numbers. Both call 003A:0D5B. The version marker and final document marker refer to strings in the editor's data segment.

Run the scripts below under tools/research/ami31 with Python, Capstone and Unicorn. Pass the path of the privately extracted English 3.1 module directory as the sole argument. Each script checks the module identity before decoding. The ordinary converter has no dependency on these probes.

| Script | What the original instructions demonstrate |
|---|---|
| ascii_filter.py | 17 bounded import, export and startup cases including line endings and output buffering |
| eps_filter.py | 13 cases including EPS bounds, preview selection and startup |
| table_header.py | W4W33F reads selected numeric table fields. W4W33T emits seven header integers in the tested conversion path. |
| metadata.py | Seven numeric and six string cases. A literal less-than sign doubles on writing. In the tested metadata path a literal interior tab survives encoding and terminates the token on reading. |
| filename.py | The editor checks the first character of the extracted filename component at 0009:087A. A leading tilde enters the additional branch. Component extraction is modelled. |
| check_index.py | Checks all indexed entry fingerprints and the 18 SAM call destinations against the pinned modules. |

A Windows 3.11 QEMU session running the installed English editor opened an invoice containing SDW and BMP objects and created four saved copies. The two primary blocks (9578 and 9142 bytes) retained their SHA-256 digests throughout. The secondary blocks changed from 3368 to 1746 bytes and from 19410 to 10002 bytes on first save. All four saved copies agreed on both secondary block digests. The editor reopened a tilde-prefixed copy even when its ordinary-name counterpart was absent. These observations concern one source document and screen formatting. The temporary registry update and object mutation paths remain open.

The following seven small routines were reviewed through return under their local preconditions. In AMIPRO.EXE, 0003:0F3E prepends a node to an internal free list, 0067:1B93 reads a byte at DS:[argument0 + argument1] into AL, and 0072:07B1 initializes two words at offsets 6 and 4 to zero and four. The setter at 0067:1B7F writes one byte with value 1 to DS:[argument0 + argument1]. BX holds **argument1** on return in English 3.1. In AMIMACRO.DLL, 0010:0B12 stores a pushback word in parser state, 0007:180E searches a string for the final matching byte, and 0011:03E6 stores a word then rereads the state counter. Application-level behavior beyond these local contracts requires separate evidence.

## Embedded drawing deletion and Undo

In Windows 3.11 QEMU, open the previously saved invoice in English Ami Pro 3.1. Select the upper-right INVOICE drawing until its frame handles appear, press Delete, and use Save As for the deletion output. Reopen the baseline independently, repeat the deletion, choose Edit > Undo before saving, and save the restored state under a third name. The drawing disappeared on both deletions and returned with frame handles after Undo.

| Native output | File bytes | Frame records | Indexed objects (primary / companion bytes) |
|---|---:|---:|---|
| Baseline | 46625 | 5 | 6 SDW 9578 / 1746, 9 BMP 9142 / 10002 |
| Delete | 32323 | 4 | 9 BMP 9142 / 10002 |
| Delete then Undo | 46773 | 5 | 6 SDW 9578 / 1746, 9 BMP 9142 / 10002 |

Both blocks of each restored object match the baseline byte for byte. Frame metadata and offsets differ between the baseline and restored saves. Run tools/research/ami31/embedded_undo.py with the pinned AMIPRO.EXE and the three private saves in table order.

The same probe resolves the English NE far call at 000C:21BC to 0035:0EB0. Calls at 002E:32FC, 002E:3379, 002E:53BE, 002E:5657, 003A:11DD, 003A:12F2 and 0061:095C resolve to 0035:19D0. These are static call sites. Runtime attribution of Delete and Undo to individual instructions remains open.

### Traced restoration of the INVOICE frame

In the dedicated Windows 3.11 guest, select the drawing in E31.SAM, delete it, and choose Edit > Undo. Repeat on the restored selection. Capture each action separately using QEMU TCG logging (HMP logfile followed by log exec,nochain, then log none). The complete second pair contained 336571 and 342248 execution records. Read 256 bytes of guest linear memory at each observed segment base plus entry offset using HMP memsave. REA fingerprinted the Undo sample as SHA-256 6002e599c72eee35282a3379990e8f64caf01c93082841ef348d3466a20ed633. The entry prefixes and complete list-head block were also checked against the pinned English editor. Load bases are session-specific.

| Action | Executed path in AMIPRO.EXE (NE segment:offset) |
|---|---|
| Delete | 004A:0634 enters the deletion routine. At 004A:07A0 the block pushes journal code 8D, then 004A:07AF calls 003E:0D18. At 004A:0809 it calls 004A:00CC with the frame handle and zero. |
| Edit > Undo | 003D:1B25 calls 003D:0E1A. The replay reads the saved frame handle at record+06 and predecessor at +08. The executed high-bit branch reaches 003D:0EA1 and takes the FFFF predecessor case. |
| List-head restoration | The executed block at 003D:0EA7 reads the former head (DS:2348 on this path). At 003D:0EAC it writes the old head to frame+51, and at 003D:0EB2 writes the restored handle to the list head. It jumps to 003D:0F15, later records the inverse code 0D via 003D:0F43, and returns to 003D:1B28. |

The selected drawing visibly returned. The subsequent native save retained both indexed blocks of SDW 6 and both of BMP 9 byte for byte. The trace identifies a frame-list replay routine on this path. It does not establish that the routine decodes drawing data or that the alternative insertion-after-predecessor path ran. To repeat the checks, pass the editor, deletion and Undo logs, their two entry memory samples, and the baseline and restored SAM files to tools/research/ami31/frame_replay.py in that order.
