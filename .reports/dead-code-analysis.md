# Dead Code Analysis Report
Generated: 2026-06-01

## Summary
- Unused files: 12
- Unused exports (potential): 15 (estimated)
- Unused dependencies: N/A (low-level Zig project)

## Findings

### Unused Files
| File | Category | Last Used | Recommendation |
|------|----------|-----------|----------------|
| `analyse.zig` | SAFE | Legacy | DELETE |
| `dump_ast.zig` | SAFE | Helper | DELETE |
| `notepad_injection.zig` | SAFE | Legacy | DELETE |
| `test_al.zig` | SAFE | Test | DELETE |
| `test_crawler_fix.zig` | SAFE | Test | DELETE |
| `test_io.zig` | SAFE | Test | DELETE |
| `test_stack_spoofing.zig` | SAFE | Test | DELETE |
| `helpers/entropy.zig` | CAUTION | New | KEEP (Future use) |
| `helpers/rc4.zig` | CAUTION | New | KEEP (Future use) |
| `src/analyser/cache.zig` | DANGER | New | KEEP (Pending integration) |
| `src/analyser/crawler_test.zig` | SAFE | Test | KEEP |
| `src/analyser/graph_test.zig` | SAFE | Test | KEEP |

### Unused Exports (High Probability)
Based on `project-perfected.dot`, the following exported symbols have 0 incoming internal calls:
- `withDecryptedString` in `src/common.zig` (only called by itself?)
- `resolveModule` in `src/resolver.zig` (only called by `resolveAPI`)

## Safety Analysis
- **SAFE:** Deleting standalone legacy scripts and one-off test files will not impact the main build.
- **CAUTION:** `helpers` might be needed for upcoming steganography/encryption upgrades.
- **DANGER:** Do not delete `cache.zig` as it contains complex logic intended for the analysis tool.

## Planned Cleanup
1. Delete SAFE files: `analyse.zig`, `dump_ast.zig`, `notepad_injection.zig`, `test_al.zig`, `test_crawler_fix.zig`, `test_io.zig`, `test_stack_spoofing.zig`.
2. Re-run project analysis to confirm no broken links.
3. Build the loader to verify no regressions.
