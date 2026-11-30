// Ghidra Headless pre-script for large binaries (> 1.5MB, e.g. Rust/C++).
// Disables the slowest O(N^2) auto-analyzers while keeping disassembly, functions, strings, xrefs,
// and demanglers active so cold import completes in ~15-30s instead of hitting the 105s timeout.
//@category ClapTheFlag

import ghidra.app.script.GhidraScript;

public class FastAnalysisPreset extends GhidraScript {
    private static final String[] SLOW_ANALYZERS = new String[] {
        "Decompiler Parameter ID",
        "Stack",
        "Non-Returning Functions - Discovered",
        "Call Convention ID",
        "Embedded Media",
        "DWARF",
    };

    @Override
    protected void run() throws Exception {
        if (currentProgram == null) return;
        for (String name : SLOW_ANALYZERS) {
            try {
                setAnalysisOption(currentProgram, name, "false");
            } catch (Exception ignored) {
                // Analyzer may not apply to this architecture/format
            }
        }
    }
}
