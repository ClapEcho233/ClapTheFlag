// Ghidra Headless post-script for ClapTheFlag `ghidra_decompile` ACI tool.
// Modes:
//   Batch : --batch <manifest_tsv> <out_dir> <display_name>
//   Legacy: <action: overview|list_functions|decompile|xrefs> <target_or_dash> <limit> <out_file>
//@category ClapTheFlag

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Set;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;

public class DecompileQuery extends GhidraScript {

    private static final Set<String> MAIN_NAMES = new HashSet<>(
        Arrays.asList("main", "_main", "wmain", "WinMain", "wWinMain", "init_module")
    );
    private static final Set<String> CRT_SKIP = new HashSet<>(
        Arrays.asList("_init", "_fini", "__libc_csu_init", "__libc_csu_fini",
                      "frame_dummy", "register_tm_clones", "deregister_tm_clones",
                      "__do_global_dtors_aux")
    );

    private DecompInterface sharedIfc;

    private DecompInterface getDecompiler() {
        if (sharedIfc == null) {
            sharedIfc = new DecompInterface();
            sharedIfc.openProgram(currentProgram);
        }
        return sharedIfc;
    }

    private Function resolveFunction(String target) {
        if (target == null || target.equals("-") || target.isEmpty()) {
            return null;
        }
        Function exactFallback = null;
        FunctionIterator iter = currentProgram.getFunctionManager().getFunctions(true);
        while (iter.hasNext()) {
            Function f = iter.next();
            if (f.getName().equals(target)) {
                if (!f.isExternal() && !f.isThunk()) return f;
                if (exactFallback == null) exactFallback = f;
            }
        }
        if (exactFallback != null) return exactFallback;

        boolean has0x = target.startsWith("0x") || target.startsWith("0X");
        String hex = has0x ? target.substring(2) : target;
        if (has0x || hex.matches("^[0-9a-fA-F]{5,}$")) {
            try {
                Address addr = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(hex);
                if (addr != null) {
                    Function f = getFunctionContaining(addr);
                    if (f != null) return f;
                    f = getFunctionAt(addr);
                    if (f != null) return f;
                }
            } catch (Exception ignored) {
            }
        }

        String lower = target.toLowerCase();
        Function subFallback = null;
        iter = currentProgram.getFunctionManager().getFunctions(true);
        while (iter.hasNext()) {
            Function f = iter.next();
            if (f.getName().toLowerCase().contains(lower)) {
                if (!f.isExternal() && !f.isThunk()) return f;
                if (subFallback == null) subFallback = f;
            }
        }
        return subFallback;
    }

    private String decompileOne(Function f, int timeoutSec, int maxChars) {
        StringBuilder sb = new StringBuilder();
        sb.append("// Function: ").append(f.getName())
          .append(" @ 0x").append(f.getEntryPoint().toString())
          .append(" (size=").append(f.getBody().getNumAddresses()).append(")\n");
        DecompileResults res = getDecompiler().decompileFunction(f, timeoutSec, monitor);
        if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
            String code = res.getDecompiledFunction().getC();
            if (maxChars > 0 && code.length() > maxChars) {
                sb.append(code, 0, maxChars)
                  .append("\n/* ... truncated at ").append(maxChars)
                  .append(" chars; call action='decompile' on this function for full output ... */\n");
            } else {
                sb.append(code);
            }
            return sb.toString();
        }
        return null;
    }

    private List<Function> pickOverviewTargets(List<Function> nonThunks) {
        List<Function> out = new ArrayList<>();
        // 1. Named main / entry symbol
        for (Function f : nonThunks) {
            if (MAIN_NAMES.contains(f.getName())) {
                out.add(f);
                return out;
            }
        }
        // 2. Entry point (_start / entry / external entry) + first referenced real function (stripped ELF)
        Function entryFn = resolveFunction("entry");
        if (entryFn == null) entryFn = resolveFunction("_start");
        if (entryFn == null) {
            AddressIterator eps = currentProgram.getSymbolTable().getExternalEntryPointIterator();
            while (eps.hasNext()) {
                Function f = getFunctionAt(eps.next());
                if (f != null && !f.isExternal() && !f.isThunk()) {
                    entryFn = f;
                    break;
                }
            }
        }
        if (entryFn != null) {
            out.add(entryFn);
            AddressIterator srcIter = currentProgram.getReferenceManager()
                .getReferenceSourceIterator(entryFn.getBody(), true);
            while (srcIter.hasNext()) {
                Reference[] refs = currentProgram.getReferenceManager().getReferencesFrom(srcIter.next());
                for (Reference r : refs) {
                    Function candidate = getFunctionAt(r.getToAddress());
                    if (candidate != null && !candidate.isExternal() && !candidate.isThunk()
                            && !candidate.equals(entryFn) && !CRT_SKIP.contains(candidate.getName())
                            && candidate.getBody().getNumAddresses() > 16) {
                        out.add(candidate);
                        return out;
                    }
                }
            }
            return out;
        }
        // 3. Fallback (e.g. .o / .ko / .so): largest non-thunk function
        if (!nonThunks.isEmpty()) {
            out.add(nonThunks.get(0));
        }
        return out;
    }

    private String[] executeQuery(String action, String target, int limit, String displayName, int decompTimeoutSec) {
        StringBuilder sb = new StringBuilder();
        if (action.equals("overview")) {
            List<Function> nonThunks = new ArrayList<>();
            int thunkCount = 0;
            int externalCount = 0;
            FunctionIterator iter = currentProgram.getFunctionManager().getFunctions(true);
            while (iter.hasNext()) {
                Function f = iter.next();
                if (f.isExternal()) { externalCount++; continue; }
                if (f.isThunk()) { thunkCount++; continue; }
                nonThunks.add(f);
            }
            nonThunks.sort(
                Comparator.comparingLong((Function f) -> f.getBody().getNumAddresses()).reversed()
                    .thenComparing(f -> f.getEntryPoint())
            );
            sb.append("# Overview: ").append(displayName)
              .append(" [").append(currentProgram.getLanguageID().toString())
              .append(", base=0x").append(currentProgram.getImageBase().toString()).append("]\n")
              .append(String.format("Functions: %d non-thunk, %d thunks, %d externals\n\n",
                  nonThunks.size(), thunkCount, externalCount));
            sb.append("## Top Non-Thunk Functions (by size)\n");
            int shown = Math.min(limit, nonThunks.size());
            for (int i = 0; i < shown; i++) {
                Function f = nonThunks.get(i);
                sb.append(String.format("0x%s  %-36s  size=%d\n",
                    f.getEntryPoint().toString(), f.getName(), f.getBody().getNumAddresses()));
            }
            if (nonThunks.size() > shown) {
                sb.append(String.format("... (%d more non-thunk functions; use list_functions with higher limit)\n",
                    nonThunks.size() - shown));
            }
            List<Function> autoTargets = pickOverviewTargets(nonThunks);
            if (!autoTargets.isEmpty()) {
                sb.append("\n## Entry / Main Decompilation\n");
                for (Function f : autoTargets) {
                    String code = decompileOne(f, Math.min(20, decompTimeoutSec), 8000);
                    if (code != null) {
                        sb.append(code).append("\n");
                    } else {
                        sb.append("// Decompilation timed out or failed for ").append(f.getName()).append("\n");
                    }
                }
            }
            return new String[] { "OK", sb.toString() };
        }

        if (action.equals("list_functions")) {
            List<Function> nonThunks = new ArrayList<>();
            List<Function> thunks = new ArrayList<>();
            FunctionIterator iter = currentProgram.getFunctionManager().getFunctions(true);
            while (iter.hasNext()) {
                Function f = iter.next();
                if (f.isExternal()) continue;
                if (f.isThunk()) thunks.add(f);
                else nonThunks.add(f);
            }
            List<Function> toList = nonThunks.isEmpty() ? thunks : nonThunks;
            sb.append("# Functions in ").append(displayName).append("\n");
            int count = Math.min(limit, toList.size());
            for (int i = 0; i < count; i++) {
                Function f = toList.get(i);
                sb.append(String.format("0x%s  %-36s  size=%d\n",
                    f.getEntryPoint().toString(), f.getName(), f.getBody().getNumAddresses()));
            }
            sb.append(String.format("\n(listed %d/%d non-thunk functions; %d thunks omitted)\n",
                count, nonThunks.size(), thunks.size()));
            return new String[] { "OK", sb.toString() };
        }

        if (action.equals("decompile")) {
            Function f = resolveFunction(target);
            if (f == null) {
                return new String[] { "ERR", "ERROR: Function not found for target '" + target + "'\n" };
            }
            String code = decompileOne(f, decompTimeoutSec, 0);
            if (code == null) {
                return new String[] { "ERR", "ERROR: Decompilation failed for " + f.getName() + "\n" };
            }
            return new String[] { "OK", code };
        }

        if (action.equals("xrefs")) {
            Function f = resolveFunction(target);
            if (f == null) {
                return new String[] { "ERR", "ERROR: Function not found for target '" + target + "'\n" };
            }
            sb.append("# XRefs for ").append(f.getName())
              .append(" @ 0x").append(f.getEntryPoint().toString()).append("\n\n");
            sb.append("## Callers (incoming references):\n");
            ReferenceIterator refsTo = currentProgram.getReferenceManager().getReferencesTo(f.getEntryPoint());
            int n = 0;
            while (refsTo.hasNext() && n < limit) {
                Reference r = refsTo.next();
                Function caller = getFunctionContaining(r.getFromAddress());
                sb.append(String.format("- 0x%s (%s) [%s]\n",
                    r.getFromAddress().toString(),
                    caller != null ? caller.getName() : "unknown",
                    r.getReferenceType().getName()));
                n++;
            }
            sb.append("\n## Callees (called functions):\n");
            Iterator<Function> called = f.getCalledFunctions(monitor).iterator();
            int m = 0;
            while (called.hasNext() && m < limit) {
                Function callee = called.next();
                sb.append(String.format("- 0x%s %s\n", callee.getEntryPoint().toString(), callee.getName()));
                m++;
            }
            return new String[] { "OK", sb.toString() };
        }

        return new String[] { "ERR", "ERROR: Unsupported action '" + action + "'\n" };
    }

    private static void writeUtf8(File file, String content) throws Exception {
        try (PrintWriter pw = new PrintWriter(
                new OutputStreamWriter(new FileOutputStream(file), StandardCharsets.UTF_8))) {
            pw.print(content);
        }
    }

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        try {
            if (args.length >= 4 && args[0].equals("--batch")) {
                Path manifest = Path.of(args[1]);
                File outDir = new File(args[2]);
                String displayName = args[3];
                List<String> lines = Files.readAllLines(manifest, StandardCharsets.UTF_8);
                int decompTimeout = lines.size() > 2 ? 20 : 28;
                for (String line : lines) {
                    if (line.trim().isEmpty()) continue;
                    String[] parts = line.split("\t", 4);
                    if (parts.length < 4) continue;
                    String qid = parts[0];
                    String action = parts[1];
                    int limit = Integer.parseInt(parts[2]);
                    String target = parts[3];
                    String[] res = executeQuery(action, target, limit, displayName, decompTimeout);
                    writeUtf8(new File(outDir, qid + ".out"), res[0] + "\n" + res[1]);
                }
            } else if (args.length >= 4) {
                String[] res = executeQuery(args[0], args[1], Integer.parseInt(args[2]), currentProgram.getName(), 30);
                writeUtf8(new File(args[3]), res[1]);
            } else {
                throw new IllegalArgumentException("Expected 4 args");
            }
        } finally {
            if (sharedIfc != null) {
                sharedIfc.dispose();
                sharedIfc = null;
            }
        }
    }
}
