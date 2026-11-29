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

### Restoring the regions caption after its predecessor

In the English 3.1 invoice, select the caption between the logo and the INVOICE title (frame 10). Trace Delete and Edit > Undo separately with QEMU exec,nochain. The caption disappeared and returned with selection handles. Save the restored document. Independently reopen the baseline, delete the same caption, and save the deletion control.

| Save | Frame IDs in serialized order |
|---|---|
| Baseline | 6, 10, 9, 1, 7 |
| Delete | 6, 9, 7, 1 |
| Delete then Undo | 6, 10, 9, 7, 1 |

Delete entered 004A:0634 and reached the journal and removal paths at 004A:07A0 and 004A:0803. Undo entered 003D:0E1A via 003D:1B25. In segment 003D the observed block sequence EA1, EB6, EE0, EBD, EE6, EEE, EF9, F15 shows a non-sentinel predecessor and a match at the first list node. The block at 0EF9 reads the predecessor's former successor at +51. At 0F01 the frame's +51 receives that successor. At 0F07 the predecessor's +51 receives the restored frame handle. The 23 bytes from 0EF9 up to the next far call matched the loaded memory sample. REA identified the 256-byte sample at 003D:0E1A by the same SHA-256 as in the INVOICE experiment.

The saved neighborhood identifies frame 6 (INVOICE) before frame 10 and frame 9 after it. The indexed blocks for objects 6 and 9 are byte-identical in all three saves. Frames 1 and 7 appear in the opposite order to the baseline in both outputs. This comparison establishes the restored caption's local order. The guest handles themselves were not recorded as SAM IDs.

Run tools/research/ami31/frame_predecessor.py with the editor, the Delete and Undo logs, the two 256-byte entry samples and the three SAM files in table order.

### Why invoice frames 1 and 7 change order

Three native Save As outputs were compared. Opening the original invoice baseline (6, 10, 9, 1, 7) and immediately saving gave 6, 10, 9, 7, 1. An independent open of the same baseline, Delete and Edit > Undo on caption 10, then Save As gave the same sequence. Closing both documents, reopening the simple save and saving again gave 6, 10, 9, 1, 7. The two indexed assets and their companion blocks remained byte-identical throughout.

On load, the five top-level frame records pass through AMIPRO.EXE 000C:085E (reader 000C:1A7D), then 000C:08D0 calls 004A:0347 to insert the frame. The last two records have flags 00180084h and 001800C4h. Both take the branch selected by bit 08h of frame byte +04 (serialized mask 00080000h). Starting at 004A:0365, the routine reads the current list head at DS:234A, writes it to the incoming frame's +51 at 0368, and installs the incoming handle as the head at 036B. Reading 1 then 7 therefore produces a chain starting with 7 then 1. The other three records take the branch at 0372.

On both saves the traversal at 003A:3BA0 visits three list heads in order: DS:234C (empty), DS:2348 (three frames), DS:234A (two frames). It calls the single-frame writer 003A:2A0F at 3BFC and follows frame+51 at 3C05. The relative order of the last two therefore changes at load time and is emitted by forward traversal. This experiment concerns serialized records; visual stacking was not measured.

The REA SHA-256 for the 60-byte live insertion sample was f07b4190bba604cdce639b064b08fcfcb5e6f053542ada756c01062ff27db157. Run tools/research/ami31/frame_order.py with the pinned editor, opening trace, simple-save and post-Undo save traces (QEMU exec,nochain), the 60-byte insertion and 144-byte writer entry samples, then the baseline, simple, post-Undo and reopened simple-save outputs.

### Foreground of two overlapping anchored tables

In the dedicated English 3.1 guest, a private invoice derivative retains the two original table records, contents, IDs and anchor types. Use two columns whose horizontal extents overlap (1077..9700 and 1450..10828). Put table 7 in the first column, then an ordinary paragraph with a hard column break, then table 1. Both table rectangles start at Y=720. Setting equal frame Y coordinates alone in the original single-column flow did not create the overlap.

| Native observation | Input | First save, reopened | Second save |
|---|---|---|---|
| Relative table record order | 1, 7 | 7, 1 | 1, 7 |
| Body anchor ordinals | 1, 0 | 0, 1 | 1, 0 |
| Table IDs reached by the anchors | 7, 1 | 7, 1 | 7, 1 |
| Table paint visits on full window redraw | 7, 1 | 7, 1 | unmeasured |

AMIPRO.EXE 007E:196F calls the table drawing routine 007F:0000. At 007F:0016 it loads the frame pointer into SI, and at 007F:0019 reads the table handle at DS:[SI+4F]. QEMU execution breakpoints at 0019 on two window redraws identified the frames by their flag words, field +49 and rectangles. The visits were (7424, [1077,720,9700,2052]) then (0, [1450,720,10828,10754]) both times. The table handles at +4F changed from 1,0 to 0,1. The 64-byte live routine entry sampled with REA had SHA-256 a697fd21a9ce28ed14ce4deb46dc5096d6da6369f2d170cdbc39d474a4edfe27.

Three display controls used the same two-column layout and ordinary break paragraph, replacing the first table anchor, the second, or both with plain marker text. Compare the half-open screen crop (218,108)..(539,185) in RGB at 640x480. At 394 positions the frame-1-only, frame-7-only and neither-table controls had three distinct colors. Every such position matched frame 1 in the combined rendering. All 24717 pixels of the crop remained identical after reopening. Frame 1 paints over frame 7 where their marks compete; some frame 7 content remains visible elsewhere. This experiment covers screen rendering of these anchored tables in overlapping columns. Floating-frame stacking and printing require their own controls. The opt-in checker is tools/research/ami31/table_overlap.py.

### Bring to Front and Send to Back for floating graphics

The private fixture ZFPAIR retains two top-level, unanchored graphics from the invoice: SDW frame 6 (outlined INVOICE) and BMP frame 9 (turquoise logo). Frame 6 was positioned at (2950,1500)..(5196,1940), leaving its right edge exposed for selection. Initially the logo covered the intersecting letters. In the dedicated English 3.1 guest, select frame 6, choose Frame > Bring to Front, deselect, save as ZFUP31 and close. Reopen ZFUP31, select frame 6 at its exposed right edge, choose Frame > Send to Back, deselect, save as ZFDN31 and close. Reopen again. An initial Send to Back on the already rear frame was also performed before Bring to Front; the measured back transition starts from the reopened front state.

| State | Serialized frame IDs | Foreground at competing pixels |
|---|---|---|
| Initial | 6, 9 | BMP 9 |
| Bring to Front and reopen | 9, 6 | SDW 6 |
| Send to Back and reopen | 6, 9 | BMP 9 |

QEMU exec,nochain traced the menu commands in AMIPRO.EXE. Bring to Front enters 004A:0BAD and calls the unlink helper 004A:02B2 at 0C1B on the list headed at DS:2348. At 0C53 it calls 004A:0347 with mode 1. With this pair the insertion loop passes the other frame, sets its +51 link to the selected handle at 0472 and terminates the selected frame's link with FFFF at 0483. Send to Back enters 004A:0E50, unlinks at 0ECC, and calls the same insertion routine at 0F1B with mode 2. At 0496 it installs the selected handle as the new head and at 04BF it links the former head after it. The mode-specific comparisons run at 0423 and 0432. These observations concern two floating frames on the same page and list.

REA fingerprinted the 32-byte guest-memory entry samples as b17228fc6810cd2dc328f140cb788dff24a61e87a01e02db61bc2b481757b66e (front) and af20ac7ffb5902900624d111200aa78cd101ebbcb30e2ccc047c4bccea4bf4f9 (back). In the half-open screen crop (134,157)..(192,177), the isolated SDW has black strokes at 247 pixels where the isolated BMP has another color. All 247 switched to black in front and back to the BMP color behind. Each crop was byte-identical to its corresponding reopened crop. Both primary asset blocks were preserved. The SDW companion grew from 1746 to 1818 bytes on the first save and matched between the two saved states. Run tools/research/ami31/floating_order.py with the pinned editor, private capture directory and private SAM directory.

### Undo after a floating-frame stacking command

Open each of the previous two saved states independently in the English 3.1 guest. Select INVOICE at its exposed edge. On a fresh open, Edit > Undo was disabled immediately after Bring to Front and after Send to Back. Dismiss the menu and press Ctrl+Z before saving. Compare the same screen crop as in the foreground experiment at command completion, after the shortcut, and after closing and reopening the saved result.

| Starting foreground | Command on INVOICE | Foreground at all three checks | Saved frame IDs |
|---|---|---|---|
| BMP 9 | Bring to Front | SDW 6 | 9, 6 |
| SDW 6 | Send to Back | BMP 9 | 6, 9 |

Repeat with a lowercase x typed in the body before selecting the frame. Edit > Undo stayed enabled after either command. Invoking it removed the x and kept the new stacking order. A separately saved control with the x and Bring to Front, omitting Undo, retained the x. The two post-Undo bodies matched their empty-body controls. Thus each command left the prior typing action available to Undo and contributed no separately undoable stacking step in this test.

The command traces reached 004A:0BAD and 004A:0E50, respectively. The two enabled Undo traces reached 003D:1FB8, whose call at 1FCA enters 003D:1DD7. Dispatch masks the record code with 7F at 1A40. Slot 02 selects 003D:1AD6; the near call at 1AD8 invokes 003D:0178 for the typing edit in both runs. Neither fresh-document shortcut trace contained the Undo command entry. REA fingerprinted the eight live bytes at 003D:1AD6 as 2e48c181375a081cd06ae76d17906f3d471a42450b60d46536baa348e635c073. Run tools/research/ami31/floating_undo.py with the pinned editor, private capture directory and private SAM directory. This experiment concerns one selected floating frame on screen.

### Stacking commands with two floating frames selected

In the English 3.1 QEMU invoice derivative, the SDW INVOICE (6), the logo bitmap (9), and the regions caption (10) overlap on one page. Select INVOICE on its exposed edge, then Shift-click the exposed caption. Both sets of handles appeared. The Frame menu enabled Group (404) and grayed Bring to Front (407) and Send to Back (408). Highlighting either disabled item and pressing Enter dismissed the menu. Save As and reopen after each attempt. The three top-level frame IDs were 6,9,10 initially and in both outputs. The RGB crop (133,155)..(210,182), excluding the upper and right bounds, matched before the experiment, after each attempt with selection dismissed, and after each reopening.

In AMIPRO.EXE, 0031:07C7 calls the menu-state routine 0031:1531. The dispatch for 407 and 408 reaches 0031:15CC, which calls 0018:0197. At 15D1 the routine decrements AX, and 15D2 branches to 15E4 when the result is nonzero. That path reaches 174C and clears bit 0 of the menu-item state at ES:[SI+2]. Breakpoints identified the current menu item and AX at 15D1: both 407 and 408 returned 1 with only INVOICE selected and 2 with INVOICE and the caption selected. Passing the count check leads to additional conditions. In AMIPROUI.DLL, 0004:136D..137C maps the enabled bit to the flags supplied at 0004:137F to USER ordinal 155 (EnableMenuItem). The flags were 0 for both stacking commands with one selection and 3 with two. Group had the opposite states. These observations establish the menu behavior for an ungrouped selection; manipulating a group object is a separate operation.

REA identified the live 43-byte decision sample by SHA-256 a96fe0e3f4222cabfdd466311bfe31aa9a19c0e67546c57d4465930251c69424 and the 27-byte UI sample by faa2e56fbe0549d749443fb443fb3f21273666f8677885f0527d436cb5ee32bc. Run tools/research/ami31/floating_multiselect.py with the pinned AMIPRO.EXE, AMIPROUI.DLL, private capture directory and private SAM directory.
