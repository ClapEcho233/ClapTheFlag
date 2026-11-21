// Ghidra Headless post-script for ClapTheFlag `ghidra_decompile` ACI tool.
// Arguments: <action: list_functions|decompile|xrefs> <target_or_dash> <limit> <out_file>
//@category ClapTheFlag

import java.io.FileWriter;
import java.io.PrintWriter;
import java.util.Iterator;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;

public class DecompileQuery extends GhidraScript {

    private Function resolveFunction(String target) {
        if (target == null || target.equals("-") || target.isEmpty()) {
            return null;
        }
        // 1. Exact function name match
        FunctionIterator iter = currentProgram.getFunctionManager().getFunctions(true);
        while (iter.hasNext()) {
            Function f = iter.next();
            if (f.getName().equals(target)) {
                return f;
            }
        }
        // 2. Hex address lookup
        String hex = target.startsWith("0x") || target.startsWith("0X") ? target.substring(2) : target;
        try {
            Address addr = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(hex);
            if (addr != null) {
                Function f = getFunctionContaining(addr);
                if (f != null) return f;
                return getFunctionAt(addr);
            }
        } catch (Exception ignored) {
        }
        // 3. Case-insensitive substring fallback
        iter = currentProgram.getFunctionManager().getFunctions(true);
        String lower = target.toLowerCase();
        while (iter.hasNext()) {
            Function f = iter.next();
            if (f.getName().toLowerCase().contains(lower)) {
                return f;
            }
        }
        return null;
    }

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 4) {
            throw new IllegalArgumentException("Expected 4 args: action target limit outFile");
        }
        String action = args[0];
        String target = args[1];
        int limit = Integer.parseInt(args[2]);
        String outFile = args[3];

        StringBuilder sb = new StringBuilder();
        if (action.equals("list_functions")) {
            sb.append("# Functions in ").append(currentProgram.getName()).append("\n");
            FunctionIterator iter = currentProgram.getFunctionManager().getFunctions(true);
            int count = 0;
            while (iter.hasNext() && count < limit) {
                Function f = iter.next();
                if (f.isExternal()) continue;
                sb.append(String.format("0x%s  %-36s  size=%d\n",
                    f.getEntryPoint().toString(),
                    f.getName(),
                    f.getBody().getNumAddresses()));
                count++;
            }
            sb.append(String.format("\n(listed %d functions)\n", count));
        } else if (action.equals("decompile")) {
            Function f = resolveFunction(target);
            if (f == null) {
                sb.append("ERROR: Function not found for target '").append(target).append("'\n");
            } else {
                DecompInterface ifc = new DecompInterface();
                ifc.openProgram(currentProgram);
                DecompileResults res = ifc.decompileFunction(f, 30, monitor);
                sb.append("// Function: ").append(f.getName())
                  .append(" @ 0x").append(f.getEntryPoint().toString()).append("\n");
                if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                    sb.append(res.getDecompiledFunction().getC());
                } else {
                    sb.append("ERROR: Decompilation failed for ").append(f.getName()).append("\n");
                }
                ifc.dispose();
            }
        } else if (action.equals("xrefs")) {
            Function f = resolveFunction(target);
            if (f == null) {
                sb.append("ERROR: Function not found for target '").append(target).append("'\n");
            } else {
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
            }
        } else {
            sb.append("ERROR: Unsupported action '").append(action).append("'\n");
        }

        try (PrintWriter pw = new PrintWriter(new FileWriter(outFile))) {
            pw.print(sb.toString());
        }
    }
}
