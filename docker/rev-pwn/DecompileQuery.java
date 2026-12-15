// Ghidra Headless post-script for ClapTheFlag `ghidra_decompile` ACI tool.
// Modes:
//   Batch : --batch <manifest_tsv> <out_dir> <display_name>
//   Legacy: <action: overview|list_functions|decompile|xrefs|disasm> <target_or_dash> <limit> <out_file>
//@category ClapTheFlag

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.CodeUnitFormat;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.StackFrame;
import ghidra.program.model.listing.Variable;
import ghidra.program.database.mem.AddressSourceInfo;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;

public class DecompileQuery extends GhidraScript {

    private static final java.util.regex.Pattern CXX_STR_BIND_PAT = java.util.regex.Pattern.compile(
        "(?:basic_string|std::string::string|::string)\\s*\\(\\s*(&?[A-Za-z_][A-Za-z0-9_>-]{0,30})\\s*,\\s*\"((?:[^\"\\\\]|\\\\.){1,28})\""
    );
    private static final Set<String> MAIN_NAMES = new HashSet<>(
        Arrays.asList("main", "_main", "wmain", "WinMain", "wWinMain", "init_module")
    );
    private static final Set<String> CRT_SKIP = new HashSet<>(
        Arrays.asList("_init", "_fini", "__libc_csu_init", "__libc_csu_fini",
                      "frame_dummy", "register_tm_clones", "deregister_tm_clones",
                      "__do_global_dtors_aux")
    );
    private static final Set<String> STD_EXEC_BLOCKS = new HashSet<>(
        Arrays.asList(".text", ".init", ".fini", ".plt", ".plt.got", ".plt.sec", "EXTERNAL")
    );
    private static final Set<String> INTERESTING_IMPORTS = new HashSet<>(
        Arrays.asList(
            "gets", "strcpy", "strncpy", "strcat", "sprintf", "snprintf", "vsprintf",
            "scanf", "__isoc99_scanf", "sscanf", "read", "fgets", "fread", "memcpy", "memmove",
            "malloc", "calloc", "realloc", "free", "mmap", "mprotect", "system", "execve",
            "popen", "ptrace", "prctl", "seccomp_init", "seccomp_load", "strcmp", "strncmp", "memcmp"
        )
    );

    private static final String[] STDLIB_PREFIXES = new String[] {
        "std::", "core::", "alloc::", "gimli::", "addr2line::", "rustc_demangle::",
        "object::", "miniz_oxide::", "hashbrown::", "panic_unwind::",
        "__gnu_cxx::", "__cxxabiv1::", "operator new", "operator delete",
        "_ZN3std", "_ZN4core", "_ZN5alloc", "_ZN5gimli", "_ZN9addr2line",
        "_ZNSt", "_ZNKSt", "_ZSt", "_ZN9__gnu_cxx",
    };

    private boolean isInitCsuStub(Function f) {
        if (f == null) return false;
        String name = f.getName();
        if ("__libc_csu_init".equals(name) || "__libc_csu_fini".equals(name)) return true;
        // Structurally detect stripped __libc_csu_init (small <=200B function referencing .init_array / .init)
        if (f.getBody().getNumAddresses() > 256) return false;
        Memory mem = currentProgram.getMemory();
        AddressIterator srcIter = currentProgram.getReferenceManager()
            .getReferenceSourceIterator(f.getBody(), true);
        while (srcIter.hasNext()) {
            Reference[] refs = currentProgram.getReferenceManager().getReferencesFrom(srcIter.next());
            for (Reference r : refs) {
                Address to = r.getToAddress();
                if (to == null) continue;
                MemoryBlock blk = mem.getBlock(to);
                if (blk != null && (".init_array".equals(blk.getName()) || ".init".equals(blk.getName()) || ".fini_array".equals(blk.getName()))) {
                    return true;
                }
            }
        }
        return false;
    }

    private int[] countFunctionSignals(Function f) {
        int rodataStrings = 0;
        int callees = 0;
        Set<Address> seenData = new HashSet<>();
        Set<Address> seenCalls = new HashSet<>();
        Memory mem = currentProgram.getMemory();
        Listing listing = currentProgram.getListing();
        AddressIterator srcIter = currentProgram.getReferenceManager()
            .getReferenceSourceIterator(f.getBody(), true);
        while (srcIter.hasNext()) {
            Reference[] refs = currentProgram.getReferenceManager().getReferencesFrom(srcIter.next());
            for (Reference r : refs) {
                Address to = r.getToAddress();
                if (to == null) continue;
                if (r.getReferenceType().isCall()) {
                    if (seenCalls.add(to)) callees++;
                } else if (to.isMemoryAddress() && seenData.add(to)) {
                    Data d = listing.getDefinedDataAt(to);
                    if (d != null && d.hasStringValue()) {
                        rodataStrings++;
                    } else {
                        MemoryBlock blk = mem.getBlock(to);
                        if (blk != null && (blk.getName().contains("rodata") || blk.getName().equals(".data.rel.ro"))) {
                            String s = extractPrintableStringAt(to, 24);
                            if (s != null && s.length() >= 3) rodataStrings++;
                        }
                    }
                }
            }
        }
        return new int[] { rodataStrings, callees };
    }

    private boolean isStdlibOrCrt(Function f) {
        if (f == null) return true;
        String raw = f.getName();
        if (CRT_SKIP.contains(raw)) return true;
        String disp = displayFuncName(f);
        for (String p : STDLIB_PREFIXES) {
            if (disp.startsWith(p) || raw.startsWith(p)) return true;
        }
        return false;
    }

    private String formatSecurityImportsAndStrings() {
        StringBuilder out = new StringBuilder();
        Map<String, LinkedHashSet<String>> impCallers = new LinkedHashMap<>();
        FunctionIterator fIter = currentProgram.getFunctionManager().getFunctions(true);
        while (fIter.hasNext()) {
            Function f = fIter.next();
            if (!f.isExternal() && !f.isThunk()) continue;
            String rawName = f.getName();
            String baseName = rawName.startsWith("_") && !INTERESTING_IMPORTS.contains(rawName)
                ? rawName.replaceFirst("^_+", "") : rawName;
            boolean interesting = INTERESTING_IMPORTS.contains(rawName)
                || INTERESTING_IMPORTS.contains(baseName)
                || rawName.startsWith("EVP_") || rawName.startsWith("AES_")
                || rawName.startsWith("SHA") || rawName.startsWith("MD5");
            if (!interesting) continue;
            ReferenceIterator refs = currentProgram.getReferenceManager().getReferencesTo(f.getEntryPoint());
            while (refs.hasNext()) {
                Reference ref = refs.next();
                Function caller = getFunctionContaining(ref.getFromAddress());
                if (caller == null || caller.isThunk() || caller.isExternal()) continue;
                impCallers.computeIfAbsent(rawName, k -> new LinkedHashSet<>())
                    .add(displayFuncName(caller));
            }
        }
        if (!impCallers.isEmpty()) {
            out.append("\n## Key Imported Call Sites\n");
            int lines = 0;
            for (Map.Entry<String, LinkedHashSet<String>> e : impCallers.entrySet()) {
                if (lines >= 16) break;
                List<String> cs = new ArrayList<>(e.getValue());
                if (cs.size() > 6) cs = cs.subList(0, 6);
                out.append(String.format("  %-18s <- %s\n", e.getKey(), String.join(", ", cs)));
                lines++;
            }
        }

        List<String> strLines = new ArrayList<>();
        Iterator<Data> dIter = currentProgram.getListing().getDefinedData(true);
        while (dIter.hasNext() && strLines.size() < 16) {
            Data d = dIter.next();
            if (!d.hasStringValue()) continue;
            Object val = d.getValue();
            if (val == null) continue;
            String s = val.toString().replace("\r", "\\r").replace("\n", "\\n").trim();
            if (s.length() < 3 || s.length() > 96) continue;
            String low = s.toLowerCase();
            boolean secKeyword = low.contains("flag") || low.contains("pass") || low.contains("win")
                || low.contains("admin") || low.contains("shell") || low.contains("/bin/sh")
                || low.contains("secret") || low.contains("key") || low.contains("correct")
                || low.contains("wrong") || low.contains("congrat") || low.contains("denied")
                || low.contains("ctf{") || low.contains("htb{") || low.contains("sekai{");
            boolean pwnUiKeyword = low.contains("%s") || low.contains("%p") || low.contains("%n")
                || low.contains("1. ") || low.contains("menu") || low.contains("choice")
                || low.contains("size") || low.contains("index") || low.contains("enter ")
                || low.contains("input") || low.contains("note") || low.contains("chunk");
            if (!secKeyword && !pwnUiKeyword) {
                continue;
            }
            LinkedHashSet<String> callers = new LinkedHashSet<>();
            ReferenceIterator refs = currentProgram.getReferenceManager().getReferencesTo(d.getMinAddress());
            while (refs.hasNext() && callers.size() < 4) {
                Function caller = getFunctionContaining(refs.next().getFromAddress());
                if (caller != null && !caller.isThunk() && !caller.isExternal() && !isStdlibOrCrt(caller)) {
                    callers.add(displayFuncName(caller));
                }
            }
            if (callers.isEmpty()) continue;
            strLines.add(String.format("  0x%s \"%s\" <- %s\n",
                d.getMinAddress().toString(), s.length() > 60 ? s.substring(0, 60) + "..." : s,
                String.join(", ", callers)));
        }
        if (!strLines.isEmpty()) {
            out.append("\n## Notable Referenced Strings\n");
            for (String sl : strLines) out.append(sl);
        }
        // General fallback when security/UI keyword hits are sparse (e.g. stripped VM/parser/interpreter/protocol ELFs):
        // rank user functions by distinct referenced .rodata strings and print 2-3 sample strings per function.
        if (strLines.size() < 4) {
            Map<Function, LinkedHashSet<String>> fnStrings = new LinkedHashMap<>();
            Iterator<Data> allStrs = currentProgram.getListing().getDefinedData(true);
            int scanned = 0;
            while (allStrs.hasNext() && scanned < 2500) {
                Data d = allStrs.next();
                if (!d.hasStringValue()) continue;
                scanned++;
                Object val = d.getValue();
                if (val == null) continue;
                String s = val.toString().replace("\r", "\\r").replace("\n", "\\n").trim();
                if (s.length() < 3 || s.length() > 80) continue;
                ReferenceIterator refs = currentProgram.getReferenceManager().getReferencesTo(d.getMinAddress());
                while (refs.hasNext()) {
                    Function caller = getFunctionContaining(refs.next().getFromAddress());
                    if (caller == null || caller.isThunk() || caller.isExternal() || isStdlibOrCrt(caller) || isInitCsuStub(caller)) {
                        continue;
                    }
                    LinkedHashSet<String> set = fnStrings.computeIfAbsent(caller, k -> new LinkedHashSet<>());
                    if (set.size() < 32) {
                        set.add(s.length() > 36 ? s.substring(0, 36) + "..." : s);
                    }
                }
            }
            if (!fnStrings.isEmpty()) {
                List<Map.Entry<Function, LinkedHashSet<String>>> ranked = new ArrayList<>(fnStrings.entrySet());
                ranked.sort((a, b) -> {
                    int cmp = Integer.compare(b.getValue().size(), a.getValue().size());
                    if (cmp != 0) return cmp;
                    return Long.compare(b.getKey().getBody().getNumAddresses(), a.getKey().getBody().getNumAddresses());
                });
                out.append("\n## Top String-Referencing User Functions\n");
                int limitFns = Math.min(8, ranked.size());
                for (int i = 0; i < limitFns; i++) {
                    Function f = ranked.get(i).getKey();
                    List<String> samples = new ArrayList<>(ranked.get(i).getValue());
                    if (samples.size() > 3) samples = samples.subList(0, 3);
                    out.append(String.format("  0x%s %-24s (size=%d, str_refs=%d): %s\n",
                        f.getEntryPoint().toString(), displayFuncName(f),
                        f.getBody().getNumAddresses(), ranked.get(i).getValue().size(),
                        String.join(" | ", samples.stream().map(x -> "\"" + x + "\"").toArray(String[]::new))));
                }
            }
        }
        return out.toString();
    }

    private DecompInterface sharedIfc;

    private DecompInterface getDecompiler() {
        if (sharedIfc == null) {
            sharedIfc = new DecompInterface();
            sharedIfc.openProgram(currentProgram);
        }
        return sharedIfc;
    }

    private Boolean cachedIsRelocatable = null;

    private boolean isRelocatableProgram() {
        if (cachedIsRelocatable != null) return cachedIsRelocatable;
        boolean reloc = false;
        try {
            String elfType = currentProgram.getOptions("Program Information").getString("ELF File Type", "");
            if (elfType != null && !elfType.isEmpty()) {
                String low = elfType.toLowerCase();
                reloc = low.contains("reloc") || low.contains("et_rel");
                cachedIsRelocatable = reloc;
                return reloc;
            }
        } catch (Exception ignored) {
        }
        try {
            String fmt = currentProgram.getExecutableFormat();
            if (fmt != null && fmt.toLowerCase().contains("reloc")) {
                reloc = true;
            }
        } catch (Exception ignored) {
        }
        cachedIsRelocatable = reloc;
        return reloc;
    }

    private String formatElfOffset(Address addr) {
        if (addr == null) return "?";
        long imgBase = currentProgram.getImageBase().getOffset();
        MemoryBlock blk = currentProgram.getMemory().getBlock(addr);
        // On relocatable objects (ET_REL .ko/.o), Ghidra lays out .text at imageBase + 0x40 (synthetic);
        // printing addr - imageBase as `elf_off` misleads objdump --start-address into mid-instruction desync!
        boolean isRelocatable = isRelocatableProgram();
        String primary;
        if (isRelocatable && blk != null) {
            long secOff = addr.getOffset() - blk.getStart().getOffset();
            primary = blk.getName() + "+0x" + Long.toHexString(Math.max(0, secOff));
        } else {
            long off = addr.getOffset() - imgBase;
            primary = off >= 0 ? ("0x" + Long.toHexString(off)) : ("-0x" + Long.toHexString(-off));
        }
        try {
            AddressSourceInfo src = currentProgram.getMemory().getAddressSourceInfo(addr);
            if (src != null && src.getFileOffset() >= 0) {
                long foff = src.getFileOffset();
                long off = addr.getOffset() - imgBase;
                if (isRelocatable || foff != off) {
                    return primary + ", file_off=0x" + Long.toHexString(foff);
                }
            }
        } catch (Exception ignored) {
        }
        return primary;
    }

    private Address parseHexAddressWithBaseFallback(String rawTarget) {
        if (rawTarget == null || rawTarget.isEmpty()) return null;
        String t = rawTarget.trim();
        if (t.startsWith("DAT_") || t.startsWith("FUN_") || t.startsWith("LAB_") || t.startsWith("PTR_")) {
            int idx = t.lastIndexOf('_');
            if (idx >= 0 && idx + 1 < t.length()) {
                t = t.substring(idx + 1);
            }
        }
        boolean has0x = t.startsWith("0x") || t.startsWith("0X");
        String hex = has0x ? t.substring(2) : t;
        if (!(has0x || hex.matches("^[0-9a-fA-F]{4,}$"))) {
            return null;
        }
        try {
            long raw = Long.parseUnsignedLong(hex, 16);
            AddressSpace space = currentProgram.getAddressFactory().getDefaultAddressSpace();
            Memory mem = currentProgram.getMemory();
            Address direct = space.getAddress(raw);
            if (direct != null && mem.contains(direct)) {
                return direct;
            }
            Address base = currentProgram.getImageBase();
            if (base != null && base.getOffset() != 0 && Long.compareUnsigned(raw, base.getOffset()) < 0) {
                Address based = base.add(raw);
                if (based != null && mem.contains(based)) {
                    return based;
                }
            }
            return direct;
        } catch (Exception ignored) {
            return null;
        }
    }

    private Address resolveAddress(String target) {
        if (target == null || target.equals("-") || target.isEmpty()) {
            return null;
        }
        // 1. Exact symbol lookup (prefer non-external symbol in program memory)
        SymbolIterator si = currentProgram.getSymbolTable().getSymbols(target);
        Address externalFallback = null;
        while (si.hasNext()) {
            Symbol s = si.next();
            if (!s.isExternal() && currentProgram.getMemory().contains(s.getAddress())) {
                return s.getAddress();
            }
            if (externalFallback == null) externalFallback = s.getAddress();
        }
        // 2. Hex address or DAT_/FUN_/LAB_ label (with automatic PIE/ET_REL imageBase fallback)
        Address parsed = parseHexAddressWithBaseFallback(target);
        if (parsed != null && currentProgram.getMemory().contains(parsed)) {
            return parsed;
        }
        // 3. Case-insensitive symbol substring match for non-external data/code labels
        String lower = target.toLowerCase();
        SymbolIterator all = currentProgram.getSymbolTable().getAllSymbols(true);
        while (all.hasNext()) {
            Symbol s = all.next();
            if (!s.isExternal() && s.getName().toLowerCase().contains(lower)
                    && currentProgram.getMemory().contains(s.getAddress())) {
                return s.getAddress();
            }
        }
        return externalFallback != null ? externalFallback : parsed;
    }

    private String displayFuncName(Function f) {
        String full = f.getName(true);
        return (full != null && !full.isEmpty()) ? full : f.getName();
    }

    private List<String> lastAmbiguousMatches = new ArrayList<>();

    private Function resolveFunction(String target) {
        lastAmbiguousMatches = new ArrayList<>();
        if (target == null || target.equals("-") || target.isEmpty()) {
            return null;
        }
        Function exactFallback = null;
        FunctionIterator iter = currentProgram.getFunctionManager().getFunctions(true);
        while (iter.hasNext()) {
            Function f = iter.next();
            if (displayFuncName(f).equals(target) || f.getName().equals(target)) {
                if (!f.isExternal() && !f.isThunk()) return f;
                if (exactFallback == null) exactFallback = f;
            }
        }
        if (exactFallback != null) return exactFallback;

        Address addr = parseHexAddressWithBaseFallback(target);
        if (addr != null) {
            Function f = getFunctionContaining(addr);
            if (f != null) return f;
            f = getFunctionAt(addr);
            if (f != null) return f;
        }

        if (target.equals("_start")) {
            Function ep = resolveFunction("entry");
            if (ep != null) return ep;
        }

        String lower = target.toLowerCase();
        List<Function> nonThunkMatches = new ArrayList<>();
        Function subFallback = null;
        iter = currentProgram.getFunctionManager().getFunctions(true);
        while (iter.hasNext()) {
            Function f = iter.next();
            if (f.isExternal()) continue;
            if (displayFuncName(f).toLowerCase().contains(lower) || f.getName().toLowerCase().contains(lower)) {
                if (!f.isThunk()) nonThunkMatches.add(f);
                else if (subFallback == null) subFallback = f;
            }
        }
        if (!nonThunkMatches.isEmpty()) {
            // Prefer exact `::target` suffix and non-stdlib user functions over generic stdlib substring hits
            nonThunkMatches.sort(Comparator
                .comparingInt((Function f) -> {
                    String d = displayFuncName(f).toLowerCase();
                    boolean suffix = d.endsWith("::" + lower) || f.getName().toLowerCase().equals(lower);
                    boolean std = isStdlibOrCrt(f);
                    if (suffix && !std) return 0;
                    if (!std) return 1;
                    if (suffix) return 2;
                    return 3;
                })
                .thenComparingInt(f -> displayFuncName(f).length()));
            if (nonThunkMatches.size() > 1) {
                for (int i = 1; i < Math.min(nonThunkMatches.size(), 8); i++) {
                    Function alt = nonThunkMatches.get(i);
                    lastAmbiguousMatches.add(displayFuncName(alt) + "@0x" + alt.getEntryPoint().toString());
                }
            }
            return nonThunkMatches.get(0);
        }
        return subFallback;
    }

    private String extractPrintableStringAt(Address addr, int maxLen) {
        if (addr == null) return null;
        Memory mem = currentProgram.getMemory();
        MemoryBlock blk = mem.getBlock(addr);
        if (blk == null || !blk.isInitialized()) return null;
        long avail = blk.getEnd().subtract(addr) + 1;
        int toRead = (int) Math.min(maxLen, Math.max(0, avail));
        if (toRead < 3) return null;
        byte[] buf = new byte[toRead];
        try {
            mem.getBytes(addr, buf);
        } catch (Exception ignored) {
            return null;
        }
        // Skip up to 2 leading non-printable control bytes (e.g. Linux kernel printk KERN_INFO "\x016...")
        int start = 0;
        while (start < Math.min(2, buf.length) && (buf[start] & 0xff) > 0 && (buf[start] & 0xff) < 0x20) {
            start++;
        }
        StringBuilder s = new StringBuilder();
        for (int i = start; i < buf.length; i++) {
            int b = buf[i] & 0xff;
            if (b == 0) break;
            if (b >= 0x20 && b <= 0x7e) {
                s.append((char) b);
            } else if (b == '\n') {
                s.append("\\n");
            } else if (b == '\t') {
                s.append("\\t");
            } else {
                break;
            }
        }
        if (s.length() >= 3) {
            return s.toString();
        }
        return null;
    }

    private String formatReferencedDataFooter(Function f) {
        Map<Address, String> items = new LinkedHashMap<>();
        Memory mem = currentProgram.getMemory();
        AddressIterator srcIter = currentProgram.getReferenceManager()
            .getReferenceSourceIterator(f.getBody(), true);
        while (srcIter.hasNext() && items.size() < 16) {
            Reference[] refs = currentProgram.getReferenceManager().getReferencesFrom(srcIter.next());
            for (Reference r : refs) {
                if (items.size() >= 16) break;
                Address to = r.getToAddress();
                if (to == null || !to.isMemoryAddress() || items.containsKey(to)) continue;
                if (getFunctionAt(to) != null) continue;
                MemoryBlock blk = mem.getBlock(to);
                if (blk == null || !blk.isInitialized() || blk.isExecute()) continue;

                String preview = null;
                Data d = getDataAt(to);
                if (d != null && d.hasStringValue()) {
                    Object val = d.getValue();
                    if (val != null) {
                        preview = "\"" + val.toString().replace("\n", "\\n").replace("\r", "") + "\"";
                    }
                }
                if (preview == null) {
                    String s = extractPrintableStringAt(to, 96);
                    if (s != null) {
                        preview = "\"" + s + "\"";
                    } else {
                        // Show first 16 raw bytes for non-ASCII data tables (S-boxes, keys, XOR masks)
                        long avail = blk.getEnd().subtract(to) + 1;
                        int n = (int) Math.min(16, Math.max(0, avail));
                        if (n >= 4) {
                            byte[] raw = new byte[n];
                            try {
                                mem.getBytes(to, raw);
                                boolean nonZero = false;
                                StringBuilder hx = new StringBuilder("bytes=[");
                                for (int bi = 0; bi < n; bi++) {
                                    int v = raw[bi] & 0xff;
                                    if (v != 0) nonZero = true;
                                    if (bi > 0) hx.append(' ');
                                    hx.append(String.format("%02x", v));
                                }
                                hx.append("]");
                                if (nonZero) preview = hx.toString();
                            } catch (Exception ignored) {
                            }
                        }
                    }
                }
                if (preview != null) {
                    Symbol primary = currentProgram.getSymbolTable().getPrimarySymbol(to);
                    String label = primary != null ? primary.getName() : ("0x" + to.toString());
                    if (preview.length() > 100) preview = preview.substring(0, 97) + "...\"";
                    items.put(to, String.format(" * 0x%s (elf_off=%s, %s, %s): %s\n",
                        to.toString(), formatElfOffset(to), blk.getName(), label, preview));
                }
            }
        }
        if (items.isEmpty()) return "";
        StringBuilder sb = new StringBuilder();
        sb.append("\n/* Referenced Data / Strings:\n");
        for (String line : items.values()) {
            if (sb.length() + line.length() > 1200) break;
            sb.append(line);
        }
        sb.append(" */\n");
        return sb.toString();
    }

    private String formatStackLayoutFooter(Function f) {
        try {
            StackFrame sf = f.getStackFrame();
            if (sf == null) return "";
            Variable[] locals = sf.getLocals();
            if (locals == null || locals.length == 0) return "";
            int retOff = sf.getReturnAddressOffset();
            List<Variable> stackVars = new ArrayList<>();
            for (Variable v : locals) {
                if (v != null && v.isStackVariable()) {
                    stackVars.add(v);
                }
            }
            if (stackVars.isEmpty()) return "";
            stackVars.sort(Comparator.comparingInt(Variable::getStackOffset));
            StringBuilder sb = new StringBuilder();
            sb.append("\n/* Stack Frame Layout (ret_addr_off=").append(retOff).append("):\n");
            int shown = 0;
            for (Variable v : stackVars) {
                if (shown >= 16) break;
                int off = v.getStackOffset();
                int distToRet = retOff - off;
                sb.append(String.format(" *   %-22s size=%-4d stack_off=%-+5d  dist_to_ret=0x%x (%d bytes)\n",
                    v.getName(), v.getLength(), off, Math.max(0, distToRet), distToRet));
                shown++;
            }
            sb.append(" */\n");
            return sb.toString();
        } catch (Exception ignored) {
            return "";
        }
    }

    private String decompileRaw(Function f, int timeoutSec) {
        StringBuilder sb = new StringBuilder();
        sb.append("// Function: ").append(displayFuncName(f))
          .append(" @ 0x").append(f.getEntryPoint().toString())
          .append(" (elf_off=").append(formatElfOffset(f.getEntryPoint()))
          .append(", size=").append(f.getBody().getNumAddresses()).append(")\n");
        DecompileResults res = getDecompiler().decompileFunction(f, timeoutSec, monitor);
        if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
            sb.append(res.getDecompiledFunction().getC());
            sb.append(formatStackLayoutFooter(f));
            sb.append(formatReferencedDataFooter(f));
            return sb.toString();
        }
        return null;
    }

    private boolean isPureDeclarationBlock(String block) {
        if (block == null || block.isEmpty()) return false;
        int declCount = 0;
        for (String rawLine : block.split("\n")) {
            String t = rawLine.trim();
            if (t.isEmpty() || t.startsWith("//") || t.startsWith("/*") || t.startsWith("*")) {
                continue;
            }
            if (!t.endsWith(";")) return false;
            if (t.contains("}") || t.contains("{") || t.contains(" = ")
                    || t.startsWith("if ") || t.startsWith("if(")
                    || t.startsWith("for ") || t.startsWith("for(")
                    || t.startsWith("while ") || t.startsWith("while(")
                    || t.startsWith("switch ") || t.startsWith("switch(")
                    || t.startsWith("return ") || t.equals("return;")
                    || t.startsWith("goto ") || t.equals("break;") || t.equals("continue;")) {
                return false;
            }
            declCount++;
        }
        return declCount >= 6;
    }

    private boolean isStraightLineInitCandidate(String trimmed) {
        if (trimmed.isEmpty() || trimmed.startsWith("/*") || trimmed.startsWith("//") || trimmed.startsWith("*")) {
            return true;
        }
        if (trimmed.contains("{") || trimmed.contains("}")
                || trimmed.startsWith("if ") || trimmed.startsWith("if(")
                || trimmed.startsWith("else") || trimmed.startsWith("case ") || trimmed.equals("default:")
                || trimmed.startsWith("for ") || trimmed.startsWith("for(")
                || trimmed.startsWith("while ") || trimmed.startsWith("while(")
                || trimmed.startsWith("switch ") || trimmed.startsWith("switch(")
                || trimmed.startsWith("return ") || trimmed.equals("return;")
                || trimmed.startsWith("goto ") || trimmed.equals("break;") || trimmed.equals("continue;")
                || trimmed.contains("getline") || trimmed.contains("fgets")
                || trimmed.contains("scanf") || trimmed.contains("printf") || trimmed.contains("puts(")
                || trimmed.contains("fopen(") || trimmed.contains("open(") || trimmed.contains("read(")
                || trimmed.contains("cin") || trimmed.contains("cout") || trimmed.contains("exit(")) {
            return false;
        }
        return true;
    }

    private String extractPrimaryCalleeToken(String trimmed) {
        // Skip leading assignment target (e.g. `uVar1 = ...`), C casts `(type *)`, and find the real call/operator token
        int searchFrom = 0;
        int len = trimmed.length();
        while (searchFrom < len) {
            int lp = trimmed.indexOf('(', searchFrom);
            if (lp < 0) return null;
            int end = lp - 1;
            while (end >= 0 && Character.isWhitespace(trimmed.charAt(end))) end--;
            if (end < 0) {
                // Leading '(' is likely a C cast like `(basic_string *)` — skip past matching ')'
                int rp = trimmed.indexOf(')', lp + 1);
                if (rp < 0) return null;
                searchFrom = rp + 1;
                continue;
            }
            int start = end;
            while (start >= 0) {
                char ch = trimmed.charAt(start);
                if (Character.isLetterOrDigit(ch) || ch == '_' || ch == ':' || ch == '~' || ch == '<' || ch == '>' || ch == '=') {
                    start--;
                } else {
                    break;
                }
            }
            String tok = trimmed.substring(start + 1, end + 1);
            if (tok.isEmpty() || tok.equals("=") || tok.equals("int") || tok.equals("char") || tok.equals("void")
                    || tok.equals("long") || tok.equals("uint") || tok.equals("ulong")
                    || tok.equals("undefined") || tok.equals("undefined8") || tok.equals("undefined4")) {
                int rp = trimmed.indexOf(')', lp + 1);
                if (rp < 0) return null;
                searchFrom = rp + 1;
                continue;
            }
            if (tok.length() < 3 && !tok.contains("=")) {
                searchFrom = lp + 1;
                continue;
            }
            return tok;
        }
        return null;
    }

    private boolean isExplicitCxxInitLine(String trimmed) {
        return trimmed.contains("std::allocator") || trimmed.contains("::allocator(")
                || trimmed.contains("::~allocator(") || trimmed.contains("basic_string<")
                || trimmed.contains("std::string::string(") || trimmed.contains("std::string::~string(")
                || trimmed.contains("::basic_string(") || trimmed.contains("memset(")
                || trimmed.contains("std::vector<");
    }

    private String collapseCxxInitRuns(String execPart) {
        String[] lines = execPart.split("\n", -1);
        if (lines.length < 16) return execPart;
        StringBuilder out = new StringBuilder(Math.min(execPart.length(), 16384));
        int n = lines.length;
        int i = 0;
        while (i < n) {
            String t = lines[i].trim();
            if (!t.isEmpty() && !t.startsWith("/*") && !t.startsWith("//") && isStraightLineInitCandidate(t)) {
                int j = i;
                int stmtCount = 0;
                int explicitCxxCount = 0;
                int totalCalls = 0;
                Map<String, Integer> calleeFreq = new HashMap<>();
                while (j < n && isStraightLineInitCandidate(lines[j].trim())) {
                    String tj = lines[j].trim();
                    if (!tj.isEmpty() && !tj.startsWith("/*") && !tj.startsWith("//") && !tj.startsWith("*")) {
                        stmtCount++;
                        if (isExplicitCxxInitLine(tj)) explicitCxxCount++;
                        String callee = extractPrimaryCalleeToken(tj);
                        if (callee != null) {
                            totalCalls++;
                            calleeFreq.put(callee, calleeFreq.getOrDefault(callee, 0) + 1);
                        }
                    }
                    j++;
                }
                int runLen = j - i;
                boolean isRepetitiveRun = false;
                if (runLen >= 8 && explicitCxxCount >= 4) {
                    isRepetitiveRun = true;
                } else if (stmtCount >= 12 && totalCalls >= 8) {
                    List<Integer> freqs = new ArrayList<>(calleeFreq.values());
                    freqs.sort((a, b) -> Integer.compare(b, a));
                    int top3 = 0;
                    for (int k = 0; k < Math.min(3, freqs.size()); k++) top3 += freqs.get(k);
                    if (top3 * 4 >= totalCalls * 3) {
                        isRepetitiveRun = true;
                    }
                }
                if (isRepetitiveRun) {
                    int keepHead = Math.min(5, runLen - 4);
                    if (keepHead >= 2 && (runLen - keepHead - 1) >= 3) {
                        for (int k = 0; k < keepHead; k++) {
                            out.append(lines[i + k]).append('\n');
                        }
                        // Preserve any distinct `(var="literal")` string bindings hidden inside collapsed C++ init runs
                        List<String> hiddenBindings = new ArrayList<>();
                        Set<String> seenHidden = new HashSet<>();
                        for (int k = i + keepHead; k < j - 1 && hiddenBindings.size() < 12; k++) {
                            java.util.regex.Matcher bm = CXX_STR_BIND_PAT.matcher(lines[k]);
                            while (bm.find() && hiddenBindings.size() < 12) {
                                String safeLit = bm.group(2).replace("*/", "* /");
                                String entry = bm.group(1) + "=\"" + safeLit + "\"";
                                if (seenHidden.add(entry)) {
                                    hiddenBindings.add(entry);
                                }
                            }
                        }
                        out.append("  /* ... ").append(runLen - keepHead - 1)
                           .append(" repetitive C++/RAII or table-init lines omitted");
                        if (!hiddenBindings.isEmpty()) {
                            out.append(" [string bindings: ")
                               .append(String.join(", ", hiddenBindings))
                               .append("]");
                        }
                        out.append("; see full export file ... */\n");
                        out.append(lines[j - 1]).append('\n');
                        i = j;
                        continue;
                    }
                }
            }
            out.append(lines[i]);
            if (i + 1 < n) out.append('\n');
            i++;
        }
        return out.toString();
    }

    private String formatOverviewPreview(String fullDecomp, int maxChars) {
        if (fullDecomp == null || maxChars <= 0 || fullDecomp.length() <= maxChars) {
            return fullDecomp;
        }
        // In Ghidra C output, local declarations live between the opening '{' and the first blank line '\n\n'.
        // Strictly verify the slice precedes the function's closing '}' and contains ONLY variable declarations
        // so zero-local functions NEVER have executable code omitted!
        int braceIdx = fullDecomp.indexOf("\n{\n");
        if (braceIdx < 0) braceIdx = fullDecomp.indexOf("{\n");
        if (braceIdx >= 0) {
            int openBrace = fullDecomp.indexOf('{', braceIdx);
            int nlAfterBrace = openBrace >= 0 ? fullDecomp.indexOf('\n', openBrace) : -1;
            int bodyStart = nlAfterBrace >= 0 ? nlAfterBrace + 1 : -1;
            int closeBrace = bodyStart > 0 ? fullDecomp.indexOf("\n}\n", bodyStart) : -1;
            // Ghidra emits whitespace-only separator lines like "\n  \n" (2 spaces) between local declarations and body,
            // not just "\n\n" — scan line-by-line for the first blank/whitespace-only line!
            int blankStart = -1;
            int blankAfter = -1;
            if (bodyStart > 0) {
                int scanLimit = closeBrace > bodyStart ? closeBrace : fullDecomp.length();
                int pos = bodyStart;
                while (pos < scanLimit) {
                    int nl = fullDecomp.indexOf('\n', pos);
                    int lineEnd = (nl >= 0 && nl < scanLimit) ? nl : scanLimit;
                    boolean wsOnly = true;
                    for (int k = pos; k < lineEnd; k++) {
                        char ch = fullDecomp.charAt(k);
                        if (ch != ' ' && ch != '\t' && ch != '\r') {
                            wsOnly = false;
                            break;
                        }
                    }
                    if (wsOnly && pos > bodyStart) {
                        blankStart = pos - 1;
                        blankAfter = (nl >= 0 && nl < scanLimit) ? nl + 1 : lineEnd;
                        break;
                    }
                    if (nl < 0 || nl >= scanLimit) break;
                    pos = nl + 1;
                }
            }
            if (bodyStart > 0 && blankStart > bodyStart
                    && (closeBrace < 0 || blankStart < closeBrace)
                    && (blankStart - bodyStart) > 400) {
                String declSlice = fullDecomp.substring(bodyStart, blankStart);
                if (isPureDeclarationBlock(declSlice)) {
                    int declLines = 1;
                    for (int i = 0; i < declSlice.length(); i++) {
                        if (declSlice.charAt(i) == '\n') declLines++;
                    }
                    String prefix = fullDecomp.substring(0, bodyStart)
                        + "  /* ... " + declLines + " local declaration lines omitted; see full export file ... */\n";
                    String execPart = collapseCxxInitRuns(fullDecomp.substring(blankAfter));
                    int avail = Math.max(400, maxChars - prefix.length());
                    if (execPart.length() > avail) {
                        return prefix + execPart.substring(0, avail)
                            + "\n/* ... truncated at " + maxChars + " chars; see auto-exported .c file or call action='decompile' ... */\n";
                    }
                    return prefix + execPart;
                }
            }
            if (bodyStart > 0) {
                String prefix = fullDecomp.substring(0, bodyStart);
                String execPart = collapseCxxInitRuns(fullDecomp.substring(bodyStart));
                int avail = Math.max(400, maxChars - prefix.length());
                if (execPart.length() > avail) {
                    return prefix + execPart.substring(0, avail)
                        + "\n/* ... truncated at " + maxChars + " chars; see auto-exported .c file or call action='decompile' ... */\n";
                }
                return prefix + execPart;
            }
        }
        return fullDecomp.substring(0, maxChars)
            + "\n/* ... truncated at " + maxChars + " chars; see auto-exported .c file or call action='decompile' ... */\n";
    }

    private String formatCompactSmallCallee(String fullDecomp, int maxChars, int maxLines) {
        if (fullDecomp == null) return "";
        int cut = fullDecomp.indexOf("\n/* Stack Frame Layout");
        if (cut < 0) cut = fullDecomp.indexOf("\n/* Referenced Data / Strings:");
        String trimmed = (cut > 0 ? fullDecomp.substring(0, cut) : fullDecomp).trim();
        StringBuilder sb = new StringBuilder();
        int emitted = 0;
        for (String ln : trimmed.split("\n")) {
            if (ln.trim().isEmpty()) continue;
            if (emitted >= maxLines || sb.length() + ln.length() + 1 > maxChars) {
                sb.append("  /* ... see auto-exported .c file ... */\n");
                break;
            }
            sb.append(ln).append('\n');
            emitted++;
        }
        return sb.toString();
    }

    private String decompileOne(Function f, int timeoutSec, int maxChars) {
        String full = decompileRaw(f, timeoutSec);
        if (full == null) return null;
        return maxChars > 0 ? formatOverviewPreview(full, maxChars) : full;
    }

    private String lastEntryTrampolineNote = null;
    private Address lastResolvedMainAddr = null;

    private List<Function> pickOverviewTargets(List<Function> nonThunks) {
        lastEntryTrampolineNote = null;
        lastResolvedMainAddr = null;
        List<Function> out = new ArrayList<>();
        // 1. Named main / entry symbol (unwrap thin Rust `main` -> `<crate>::main` shim!)
        for (Function f : nonThunks) {
            if (MAIN_NAMES.contains(f.getName())) {
                out.add(f);
                lastResolvedMainAddr = f.getEntryPoint();
                if (f.getBody().getNumAddresses() < 96) {
                    // Check for referenced user crate::main (e.g. Rust lang_start trampoline)
                    AddressIterator srcIter = currentProgram.getReferenceManager()
                        .getReferenceSourceIterator(f.getBody(), true);
                    while (srcIter.hasNext() && out.size() < 2) {
                        Reference[] refs = currentProgram.getReferenceManager().getReferencesFrom(srcIter.next());
                        for (Reference r : refs) {
                            Address to = r.getToAddress();
                            if (to == null) continue;
                            Function cand = getFunctionAt(to);
                            if (cand != null && !cand.isExternal() && !cand.isThunk()
                                    && !cand.equals(f) && !isStdlibOrCrt(cand)
                                    && cand.getBody().getNumAddresses() > 16) {
                                out.add(cand);
                                lastResolvedMainAddr = cand.getEntryPoint();
                                break;
                            }
                        }
                    }
                    if (out.size() < 2) {
                        for (Function uf : nonThunks) {
                            if (!uf.equals(f) && !isStdlibOrCrt(uf) && displayFuncName(uf).endsWith("::main")) {
                                out.add(uf);
                                lastResolvedMainAddr = uf.getEntryPoint();
                                break;
                            }
                        }
                    }
                }
                return out;
            }
        }
        // 2. Entry point (_start / entry / external entry) + resolved real main (stripped ELF)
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
            // Resolve real `main` from `_start`: on stripped GCC ELFs, `_start` loads __libc_csu_fini (r8),
            // __libc_csu_init (rcx), and main (rdi) BEFORE `call __libc_start_main`. Scan instructions in order:
            // prefer the function reference loaded into arg0 (RDI/EDI/X0/R0/A0), else the LAST non-call,
            // non-CSU function reference immediately preceding `CALL __libc_start_main` / `__uClibc_main`,
            // else a direct call target for freestanding `_start` binaries!
            Function arg0Candidate = null;
            Function lastPreStartMain = null;
            Function firstDirectCall = null;
            InstructionIterator insIter = currentProgram.getListing().getInstructions(entryFn.getBody(), true);
            while (insIter.hasNext()) {
                Instruction inst = insIter.next();
                String repr = inst.toString().toUpperCase();
                int commaIdx = repr.indexOf(',');
                String dstOp = commaIdx > 0 ? repr.substring(0, commaIdx) : repr;
                boolean isStartMainCall = false;
                Reference[] refs = inst.getReferencesFrom();
                if (refs == null) continue;
                for (Reference r : refs) {
                    Address to = r.getToAddress();
                    if (to == null) continue;
                    Function targetFn = getFunctionAt(to);
                    if (targetFn != null) {
                        String tn = targetFn.getName();
                        if (tn.contains("libc_start_main") || tn.contains("uClibc_main")) {
                            isStartMainCall = true;
                        }
                    }
                    Symbol sym = currentProgram.getSymbolTable().getPrimarySymbol(to);
                    if (sym != null) {
                        String sn = sym.getName();
                        if (sn.contains("libc_start_main") || sn.contains("uClibc_main")) {
                            isStartMainCall = true;
                        }
                    }
                }
                if (isStartMainCall) {
                    break;
                }
                boolean loadsArg0 = dstOp.matches(".*\\b(?:RDI|EDI|X0|R0|A0)\\b.*");
                for (Reference r : refs) {
                    Address to = r.getToAddress();
                    if (to == null) continue;
                    Function candidate = getFunctionAt(to);
                    if (candidate == null || candidate.isExternal() || candidate.isThunk()
                            || candidate.equals(entryFn) || CRT_SKIP.contains(candidate.getName())
                            || isInitCsuStub(candidate)) {
                        continue;
                    }
                    long candSz = candidate.getBody().getNumAddresses();
                    if (r.getReferenceType().isCall()) {
                        if (candSz > 16 && firstDirectCall == null) firstDirectCall = candidate;
                        continue;
                    }
                    if (loadsArg0 && candSz >= 4) {
                        arg0Candidate = candidate;
                    }
                    if (candSz > 16) {
                        lastPreStartMain = candidate;
                    }
                }
            }
            Function resolvedMain = arg0Candidate != null
                ? arg0Candidate
                : (lastPreStartMain != null ? lastPreStartMain : firstDirectCall);
            if (resolvedMain != null) {
                lastResolvedMainAddr = resolvedMain.getEntryPoint();
                // Skip decompiling tiny CRT `_start` boilerplate when `main` is resolved
                if (entryFn.getBody().getNumAddresses() <= 160) {
                    lastEntryTrampolineNote = "// Entry trampoline: " + displayFuncName(entryFn)
                        + " @ 0x" + entryFn.getEntryPoint().toString()
                        + " -> " + displayFuncName(resolvedMain)
                        + " @ 0x" + resolvedMain.getEntryPoint().toString() + "\n";
                    out.add(resolvedMain);
                } else {
                    out.add(entryFn);
                    out.add(resolvedMain);
                }
            } else {
                out.add(entryFn);
            }
            return out;
        }
        // 3. Fallback (e.g. .o / .ko / .so): largest non-thunk function
        if (!nonThunks.isEmpty()) {
            out.add(nonThunks.get(0));
            lastResolvedMainAddr = nonThunks.get(0).getEntryPoint();
        }
        return out;
    }

    private List<Function> getDirectUserCallees(Function caller) {
        if (caller == null) return new ArrayList<>();
        LinkedHashMap<Address, Function> callees = new LinkedHashMap<>();
        AddressIterator srcIter = currentProgram.getReferenceManager()
            .getReferenceSourceIterator(caller.getBody(), true);
        while (srcIter.hasNext()) {
            Reference[] refs = currentProgram.getReferenceManager().getReferencesFrom(srcIter.next());
            for (Reference r : refs) {
                if (!r.getReferenceType().isCall() && !r.getReferenceType().isJump()) continue;
                Address to = r.getToAddress();
                if (to == null) continue;
                Function tgt = getFunctionAt(to);
                if (tgt == null || tgt.isExternal() || tgt.isThunk() || tgt.equals(caller)
                        || isStdlibOrCrt(tgt) || isInitCsuStub(tgt)) {
                    continue;
                }
                callees.putIfAbsent(tgt.getEntryPoint(), tgt);
            }
        }
        return new ArrayList<>(callees.values());
    }

    private String formatUserCallGraph(List<Function> displayList, Function primaryMain, Map<Address, int[]> sigCache) {
        LinkedHashSet<Function> roots = new LinkedHashSet<>();
        if (primaryMain != null && !isStdlibOrCrt(primaryMain)) {
            roots.add(primaryMain);
        }
        for (Function f : displayList) {
            if (roots.size() >= 7) break;
            if (f.getBody().getNumAddresses() >= 200 && !isInitCsuStub(f)) {
                roots.add(f);
            }
        }
        StringBuilder sb = new StringBuilder();
        int edgesShown = 0;
        for (Function root : roots) {
            List<Function> callees = getDirectUserCallees(root);
            if (callees.isEmpty()) continue;
            callees.sort((a, b) -> {
                int sa = sigCache.computeIfAbsent(a.getEntryPoint(), k -> countFunctionSignals(a))[0];
                int sbStr = sigCache.computeIfAbsent(b.getEntryPoint(), k -> countFunctionSignals(b))[0];
                int cmpHasStr = Boolean.compare(sbStr > 0, sa > 0);
                if (cmpHasStr != 0) return cmpHasStr;
                int cmpStr = Integer.compare(sbStr, sa);
                if (cmpStr != 0) return cmpStr;
                return Long.compare(b.getBody().getNumAddresses(), a.getBody().getNumAddresses());
            });
            List<String> parts = new ArrayList<>();
            int cap = Math.min(8, callees.size());
            for (int i = 0; i < cap; i++) {
                Function c = callees.get(i);
                int cStr = sigCache.computeIfAbsent(c.getEntryPoint(), k -> countFunctionSignals(c))[0];
                parts.add(String.format("%s (%dB%s)", displayFuncName(c), c.getBody().getNumAddresses(),
                    cStr > 0 ? ", str=" + cStr : ""));
            }
            sb.append(String.format("  %s -> %s%s\n",
                displayFuncName(root), String.join(", ", parts),
                callees.size() > cap ? " (+" + (callees.size() - cap) + " more)" : ""));
            edgesShown++;
        }
        if (edgesShown == 0) return "";
        return "\n## Call Graph (Main & Top User Functions -> User Callees)\n" + sb.toString();
    }

    private List<Function> pickOverviewHelpers(
        List<Function> userFns,
        Function primaryMain,
        Set<Address> alreadyPicked,
        Map<Address, int[]> sigCache
    ) {
        Set<Address> mainReachable = new HashSet<>();
        if (primaryMain != null) {
            List<Function> hop1 = getDirectUserCallees(primaryMain);
            for (Function f1 : hop1) {
                mainReachable.add(f1.getEntryPoint());
                for (Function f2 : getDirectUserCallees(f1)) {
                    mainReachable.add(f2.getEntryPoint());
                }
            }
        }
        // Bound scan on huge static Go/C++ binaries to main-reachable functions + top 200 largest userFns
        List<Function> cands = new ArrayList<>();
        int scannedNonReachable = 0;
        for (Function f : userFns) {
            boolean isReachable = mainReachable.contains(f.getEntryPoint());
            if (!isReachable && scannedNonReachable >= 200) continue;
            long sz = f.getBody().getNumAddresses();
            if (alreadyPicked.contains(f.getEntryPoint()) || isStdlibOrCrt(f) || isInitCsuStub(f)) continue;
            if (sz < 256 || sz > 25000) continue;
            if (!isReachable) scannedNonReachable++;
            int[] sig = sigCache.computeIfAbsent(f.getEntryPoint(), k -> countFunctionSignals(f));
            // Generically skip tiny stringless container/allocator helpers
            if (sig[0] == 0 && sz < 400) continue;
            cands.add(f);
        }
        cands.sort((a, b) -> {
            long scoreA = (mainReachable.contains(a.getEntryPoint()) ? 1000L : 0L)
                + Math.min(sigCache.computeIfAbsent(a.getEntryPoint(), k -> countFunctionSignals(a))[0], 100) * 10L
                + Math.min(a.getBody().getNumAddresses(), 12000L) / 20L;
            long scoreB = (mainReachable.contains(b.getEntryPoint()) ? 1000L : 0L)
                + Math.min(sigCache.computeIfAbsent(b.getEntryPoint(), k -> countFunctionSignals(b))[0], 100) * 10L
                + Math.min(b.getBody().getNumAddresses(), 12000L) / 20L;
            int cmp = Long.compare(scoreB, scoreA);
            if (cmp != 0) return cmp;
            return Long.compare(b.getBody().getNumAddresses(), a.getBody().getNumAddresses());
        });
        return cands.size() > 2 ? cands.subList(0, 2) : cands;
    }

    private String formatSpecialSectionsAndConstructors(List<Function> nonThunks) {
        StringBuilder sb = new StringBuilder();
        Memory mem = currentProgram.getMemory();
        List<MemoryBlock> customExec = new ArrayList<>();
        for (MemoryBlock blk : mem.getBlocks()) {
            if (blk.isExecute() && !STD_EXEC_BLOCKS.contains(blk.getName())) {
                customExec.add(blk);
            }
        }
        if (!customExec.isEmpty()) {
            sb.append("\n## Non-Standard Executable Sections\n");
            for (MemoryBlock blk : customExec) {
                sb.append(String.format("- %s @ 0x%s..0x%s (elf_off=%s, size=%d)\n",
                    blk.getName(), blk.getStart().toString(), blk.getEnd().toString(),
                    formatElfOffset(blk.getStart()), blk.getSize()));
                int shown = 0;
                for (Function f : nonThunks) {
                    if (blk.contains(f.getEntryPoint())) {
                        sb.append(String.format("  * 0x%s  %-32s  size=%d\n",
                            f.getEntryPoint().toString(), f.getName(), f.getBody().getNumAddresses()));
                        if (++shown >= 8) break;
                    }
                }
            }
        }

        int ptrSize = currentProgram.getDefaultPointerSize();
        List<String> ctors = new ArrayList<>();
        for (String secName : new String[] { ".init_array", ".fini_array" }) {
            MemoryBlock blk = mem.getBlock(secName);
            if (blk == null || !blk.isInitialized() || ptrSize <= 0) continue;
            long count = Math.min(blk.getSize() / ptrSize, 32);
            Address cur = blk.getStart();
            for (int i = 0; i < count; i++) {
                try {
                    long val = (ptrSize == 8) ? mem.getLong(cur) : (mem.getInt(cur) & 0xffffffffL);
                    if (val != 0 && val != -1L) {
                        Address target = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(val);
                        if (!mem.contains(target) && currentProgram.getImageBase().getOffset() != 0) {
                            Address based = currentProgram.getImageBase().add(val);
                            if (mem.contains(based)) target = based;
                        }
                        Function fn = getFunctionAt(target);
                        String name = fn != null ? fn.getName() : "unknown";
                        if (!CRT_SKIP.contains(name)) {
                            ctors.add(String.format("- %s[%d]: 0x%s (elf_off=%s) %s",
                                secName, i, target.toString(), formatElfOffset(target), name));
                        }
                    }
                } catch (Exception ignored) {
                }
                cur = cur.add(ptrSize);
            }
        }
        if (!ctors.isEmpty()) {
            sb.append("\n## Constructors / Destructors (.init_array / .fini_array)\n");
            for (String c : ctors) sb.append(c).append("\n");
        }
        return sb.toString();
    }

    private String formatHexDump(Address addr, int maxBytes) {
        Memory mem = currentProgram.getMemory();
        MemoryBlock blk = mem.getBlock(addr);
        if (blk == null || !blk.isInitialized()) return "(uninitialized memory)";
        long avail = blk.getEnd().subtract(addr) + 1;
        int n = (int) Math.min(maxBytes, Math.max(0, avail));
        if (n <= 0) return "(empty)";
        byte[] buf = new byte[n];
        try {
            mem.getBytes(addr, buf);
        } catch (Exception e) {
            return "(read error: " + e.getMessage() + ")";
        }
        StringBuilder sb = new StringBuilder();
        for (int off = 0; off < n; off += 16) {
            sb.append(String.format("0x%s: ", addr.add(off).toString()));
            StringBuilder ascii = new StringBuilder();
            for (int j = 0; j < 16; j++) {
                if (off + j < n) {
                    int b = buf[off + j] & 0xff;
                    sb.append(String.format("%02x ", b));
                    ascii.append((b >= 0x20 && b <= 0x7e) ? (char) b : '.');
                } else {
                    sb.append("   ");
                }
            }
            sb.append(" |").append(ascii).append("|\n");
        }
        return sb.toString();
    }

    private String formatInstructionLine(Instruction inst, Address fnBase) {
        String repr = CodeUnitFormat.DEFAULT.getRepresentationString(inst);
        StringBuilder bytesHex = new StringBuilder();
        try {
            byte[] raw = inst.getBytes();
            int n = Math.min(raw.length, 10);
            for (int i = 0; i < n; i++) {
                if (i > 0) bytesHex.append(' ');
                bytesHex.append(String.format("%02x", raw[i] & 0xff));
            }
            if (raw.length > n) bytesHex.append("..");
        } catch (Exception ignored) {
        }
        String fnRel = "";
        if (fnBase != null) {
            long d = inst.getAddress().getOffset() - fnBase.getOffset();
            if (d >= 0) fnRel = ", fn+0x" + Long.toHexString(d);
        }
        StringBuilder line = new StringBuilder();
        line.append(String.format("0x%s (%s%s) [%s]:  %s",
            inst.getAddress().toString(), formatElfOffset(inst.getAddress()), fnRel, bytesHex.toString(), repr));
        Reference[] refs = inst.getReferencesFrom();
        if (refs != null && refs.length > 0) {
            Set<String> refNotes = new LinkedHashSet<>();
            for (Reference r : refs) {
                Address to = r.getToAddress();
                if (to == null) continue;
                Symbol sym = currentProgram.getSymbolTable().getPrimarySymbol(to);
                String name = sym != null ? sym.getName() : ("0x" + to.toString());
                String str = extractPrintableStringAt(to, 48);
                if (str != null) {
                    refNotes.add(name + "=\"" + str + "\"");
                } else if (sym != null) {
                    refNotes.add(name + "@0x" + to.toString());
                } else {
                    refNotes.add("0x" + to.toString());
                }
            }
            if (!refNotes.isEmpty()) {
                line.append("    ; refs: ").append(String.join(", ", refNotes));
            }
        }
        return line.toString();
    }

    private String[] executeQuery(String action, String target, int limit, String displayName, int decompTimeoutSec, File sideOutDir) {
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
            List<Function> userFns = new ArrayList<>();
            List<Function> stdFns = new ArrayList<>();
            for (Function f : nonThunks) {
                if (isStdlibOrCrt(f)) stdFns.add(f);
                else userFns.add(f);
            }
            List<Function> displayList = userFns.isEmpty() ? nonThunks : userFns;
            sb.append("# Overview: ").append(displayName)
              .append(" [").append(currentProgram.getLanguageID().toString())
              .append(", base=0x").append(currentProgram.getImageBase().toString()).append("]\n")
              .append(String.format("Functions: %d non-thunk (%d user/app, %d stdlib/crt), %d thunks, %d externals\n",
                  nonThunks.size(), userFns.size(), stdFns.size(), thunkCount, externalCount));
            if (currentProgram.getImageBase().getOffset() != 0) {
                sb.append("(Note: Ghidra VAs include base=0x").append(currentProgram.getImageBase().toString())
                  .append("; pass either Ghidra VA or ELF offset to decompile/xrefs/disasm)\n");
            }
            List<Function> autoTargets = pickOverviewTargets(nonThunks);
            Map<Address, int[]> sigCache = new LinkedHashMap<>();
            Function primaryMain = lastResolvedMainAddr != null ? getFunctionAt(lastResolvedMainAddr) : (autoTargets.isEmpty() ? null : autoTargets.get(autoTargets.size() - 1));
            sb.append(userFns.isEmpty()
                ? "\n## Top Non-Thunk Functions (by size)\n"
                : "\n## Top User/App Functions (by size; stdlib/CRT omitted from top list)\n");
            int shown = Math.min(limit, displayList.size());
            for (int i = 0; i < shown; i++) {
                Function f = displayList.get(i);
                int[] sig = sigCache.computeIfAbsent(f.getEntryPoint(), k -> countFunctionSignals(f));
                String tag = (lastResolvedMainAddr != null && lastResolvedMainAddr.equals(f.getEntryPoint())
                    && lastEntryTrampolineNote != null) ? " [entry->main]" : "";
                sb.append(String.format("0x%s (off=%-14s)  %-34s  size=%-6d str=%-3d calls=%d%s\n",
                    f.getEntryPoint().toString(), formatElfOffset(f.getEntryPoint()),
                    displayFuncName(f), f.getBody().getNumAddresses(), sig[0], sig[1], tag));
            }
            if (displayList.size() > shown || !stdFns.isEmpty()) {
                sb.append(String.format("... (%d more user functions, %d stdlib/crt functions; use list_functions with filter= or search_strings)\n",
                    Math.max(0, displayList.size() - shown), stdFns.size()));
            }
            sb.append(formatUserCallGraph(displayList, primaryMain, sigCache));
            sb.append(formatSpecialSectionsAndConstructors(nonThunks));
            sb.append(formatSecurityImportsAndStrings());

            Set<Address> alreadyPicked = new HashSet<>();
            for (Function f : autoTargets) alreadyPicked.add(f.getEntryPoint());
            List<Function> helperTargets = pickOverviewHelpers(displayList, primaryMain, alreadyPicked, sigCache);
            for (Function hf : helperTargets) alreadyPicked.add(hf.getEntryPoint());
            List<Function> smallMainCallees = new ArrayList<>();
            Map<Address, Integer> mainCallCounts = new HashMap<>();
            if (primaryMain != null) {
                AddressIterator mSrcIter = currentProgram.getReferenceManager()
                    .getReferenceSourceIterator(primaryMain.getBody(), true);
                while (mSrcIter.hasNext()) {
                    Reference[] refs = currentProgram.getReferenceManager().getReferencesFrom(mSrcIter.next());
                    for (Reference r : refs) {
                        if (!r.getReferenceType().isCall() && !r.getReferenceType().isJump()) continue;
                        Address to = r.getToAddress();
                        if (to != null) {
                            mainCallCounts.put(to, mainCallCounts.getOrDefault(to, 0) + 1);
                        }
                    }
                }
                for (Function sc : getDirectUserCallees(primaryMain)) {
                    if (alreadyPicked.contains(sc.getEntryPoint())) continue;
                    long sz = sc.getBody().getNumAddresses();
                    if (sz >= 8 && sz <= 600) {
                        smallMainCallees.add(sc);
                    }
                }
                // Rank small direct callees of main by call frequency inside main FIRST so hot inner-loop
                // indexing/comparison/step primitives (e.g. 50-200x calls) are NEVER evicted by 1-call wrappers!
                smallMainCallees.sort((a, b) -> {
                    int ca = mainCallCounts.getOrDefault(a.getEntryPoint(), 0);
                    int cb = mainCallCounts.getOrDefault(b.getEntryPoint(), 0);
                    int cmpCnt = Integer.compare(cb, ca);
                    if (cmpCnt != 0) return cmpCnt;
                    int sa = sigCache.computeIfAbsent(a.getEntryPoint(), k -> countFunctionSignals(a))[0];
                    int sbStr = sigCache.computeIfAbsent(b.getEntryPoint(), k -> countFunctionSignals(b))[0];
                    int cmpStr = Integer.compare(sbStr, sa);
                    if (cmpStr != 0) return cmpStr;
                    return Long.compare(b.getBody().getNumAddresses(), a.getBody().getNumAddresses());
                });
                if (smallMainCallees.size() > 8) {
                    smallMainCallees = smallMainCallees.subList(0, 8);
                }
            }
            long overviewDecompStartMs = System.currentTimeMillis();
            long overviewDecompCapMs = 22000L;
            int sideIdx = 0;
            Set<String> exportedNames = new HashSet<>();

            if (!autoTargets.isEmpty()) {
                sb.append("\n## Entry / Main Decompilation\n");
                if (lastEntryTrampolineNote != null) {
                    sb.append(lastEntryTrampolineNote);
                }
                for (Function f : autoTargets) {
                    long remMs = overviewDecompCapMs - (System.currentTimeMillis() - overviewDecompStartMs);
                    if (remMs < 3000L) break;
                    int perTimeout = (int) Math.min(Math.min(12, decompTimeoutSec), Math.max(3L, remMs / 1000L));
                    String full = decompileRaw(f, perTimeout);
                    if (full != null) {
                        if (sideOutDir != null) {
                            String exportKey = displayFuncName(f);
                            if (exportedNames.add(exportKey)) {
                                try {
                                    writeUtf8(new File(sideOutDir, String.format("auto_decompile__%02d.out", sideIdx++)),
                                        exportKey + "\n" + full);
                                } catch (Exception ignored) {
                                }
                            }
                        }
                        sb.append(formatOverviewPreview(full, 5400)).append("\n");
                    } else {
                        sb.append("// Decompilation timed out or failed for ").append(displayFuncName(f)).append("\n");
                    }
                }
            }
            if (!helperTargets.isEmpty()) {
                StringBuilder helperSb = new StringBuilder();
                for (Function hf : helperTargets) {
                    long remMs = overviewDecompCapMs - (System.currentTimeMillis() - overviewDecompStartMs);
                    if (remMs < 4000L) break;
                    int perTimeout = (int) Math.min(Math.min(7, decompTimeoutSec), Math.max(3L, remMs / 1000L));
                    String full = decompileRaw(hf, perTimeout);
                    if (full != null) {
                        if (sideOutDir != null) {
                            String exportKey = displayFuncName(hf);
                            if (exportedNames.add(exportKey)) {
                                try {
                                    writeUtf8(new File(sideOutDir, String.format("auto_decompile__%02d.out", sideIdx++)),
                                        exportKey + "\n" + full);
                                } catch (Exception ignored) {
                                }
                            }
                        }
                        helperSb.append(formatOverviewPreview(full, 2200)).append("\n");
                    }
                }
                if (helperSb.length() > 0) {
                    sb.append("\n## Top Helper / Table Function Decompilation\n").append(helperSb);
                }
            }
            if (!smallMainCallees.isEmpty()) {
                StringBuilder smallSb = new StringBuilder();
                for (Function sc : smallMainCallees) {
                    long remMs = overviewDecompCapMs - (System.currentTimeMillis() - overviewDecompStartMs);
                    if (remMs < 2500L) break;
                    int perTimeout = (int) Math.min(3, Math.max(2L, remMs / 1000L));
                    String full = decompileRaw(sc, perTimeout);
                    if (full != null) {
                        if (sideOutDir != null) {
                            String exportKey = displayFuncName(sc);
                            if (exportedNames.add(exportKey)) {
                                try {
                                    writeUtf8(new File(sideOutDir, String.format("auto_decompile__%02d.out", sideIdx++)),
                                        exportKey + "\n" + full);
                                } catch (Exception ignored) {
                                }
                            }
                        }
                        String compactSmall = formatCompactSmallCallee(full, 340, 7);
                        int callCnt = mainCallCounts.getOrDefault(sc.getEntryPoint(), 0);
                        if (!compactSmall.startsWith("// Function:")) {
                            smallSb.append("// ").append(displayFuncName(sc))
                                   .append(" (").append(sc.getBody().getNumAddresses()).append("B")
                                   .append(callCnt > 0 ? ", calls_in_main=" + callCnt : "").append(")\n");
                        } else if (callCnt > 1) {
                            int firstNl = compactSmall.indexOf('\n');
                            if (firstNl > 0) {
                                compactSmall = compactSmall.substring(0, firstNl) + " [calls_in_main=" + callCnt + "]" + compactSmall.substring(firstNl);
                            }
                        }
                        smallSb.append(compactSmall).append("\n");
                    }
                }
                if (smallSb.length() > 0) {
                    sb.append("\n## Small Direct Callees of main (<=600B, warm-cached)\n").append(smallSb);
                }
            }
            return new String[] { "OK", sb.toString() };
        }

        if (action.equals("list_functions")) {
            String filterLower = "";
            int startOffset = 0;
            if (target != null && !target.equals("-") && !target.isEmpty()) {
                for (String tok : target.split(";")) {
                    if (tok.startsWith("filter=")) {
                        filterLower = tok.substring(7).trim().toLowerCase();
                    } else if (tok.startsWith("offset=")) {
                        try {
                            startOffset = Math.max(0, Integer.parseInt(tok.substring(7).trim()));
                        } catch (NumberFormatException ignored) {
                        }
                    } else if (filterLower.isEmpty()) {
                        filterLower = tok.trim().toLowerCase();
                    }
                }
            }
            List<Function> nonThunks = new ArrayList<>();
            List<Function> thunks = new ArrayList<>();
            FunctionIterator iter = currentProgram.getFunctionManager().getFunctions(true);
            while (iter.hasNext()) {
                Function f = iter.next();
                if (f.isExternal()) continue;
                if (!filterLower.isEmpty()
                        && !displayFuncName(f).toLowerCase().contains(filterLower)
                        && !f.getName().toLowerCase().contains(filterLower)) {
                    continue;
                }
                if (f.isThunk()) thunks.add(f);
                else nonThunks.add(f);
            }
            List<Function> toList = nonThunks.isEmpty() ? thunks : nonThunks;
            sb.append("# Functions in ").append(displayName)
              .append(" (base=0x").append(currentProgram.getImageBase().toString());
            if (!filterLower.isEmpty()) sb.append(", filter=\"").append(filterLower).append("\"");
            if (startOffset > 0) sb.append(", offset=").append(startOffset);
            sb.append(")\n");
            int endIdx = Math.min(startOffset + limit, toList.size());
            for (int i = startOffset; i < endIdx; i++) {
                Function f = toList.get(i);
                sb.append(String.format("0x%s (rva=%-8s)  %-38s  size=%d\n",
                    f.getEntryPoint().toString(), formatElfOffset(f.getEntryPoint()),
                    displayFuncName(f), f.getBody().getNumAddresses()));
            }
            int shown = Math.max(0, endIdx - startOffset);
            sb.append(String.format("\n(listed %d [%d..%d] of %d matching non-thunk functions; %d thunks omitted)\n",
                shown, startOffset, endIdx, nonThunks.size(), thunks.size()));
            return new String[] { "OK", sb.toString() };
        }

        if (action.equals("search_strings")) {
            String filterLower = "";
            int startOffset = 0;
            if (target != null && !target.equals("-") && !target.isEmpty()) {
                for (String tok : target.split(";")) {
                    if (tok.startsWith("filter=")) {
                        filterLower = tok.substring(7).trim().toLowerCase();
                    } else if (tok.startsWith("offset=")) {
                        try {
                            startOffset = Math.max(0, Integer.parseInt(tok.substring(7).trim()));
                        } catch (NumberFormatException ignored) {
                        }
                    } else if (filterLower.isEmpty()) {
                        filterLower = tok.trim().toLowerCase();
                    }
                }
            }
            List<String> matches = new ArrayList<>();
            Iterator<Data> dIter = currentProgram.getListing().getDefinedData(true);
            while (dIter.hasNext() && matches.size() < startOffset + limit + 200) {
                Data d = dIter.next();
                if (!d.hasStringValue()) continue;
                Object val = d.getValue();
                if (val == null) continue;
                String s = val.toString().replace("\r", "\\r").replace("\n", "\\n").trim();
                if (s.length() < 3) continue;
                if (!filterLower.isEmpty() && !s.toLowerCase().contains(filterLower)) continue;
                LinkedHashSet<String> callers = new LinkedHashSet<>();
                ReferenceIterator refs = currentProgram.getReferenceManager().getReferencesTo(d.getMinAddress());
                while (refs.hasNext() && callers.size() < 4) {
                    Function caller = getFunctionContaining(refs.next().getFromAddress());
                    if (caller != null && !caller.isThunk() && !caller.isExternal()) {
                        callers.add(displayFuncName(caller));
                    }
                }
                String clipped = s.length() > 80 ? s.substring(0, 80) + "..." : s;
                String callerNote = callers.isEmpty() ? "" : (" <- " + String.join(", ", callers));
                matches.add(String.format("0x%s (elf_off=%s) \"%s\"%s",
                    d.getMinAddress().toString(), formatElfOffset(d.getMinAddress()), clipped, callerNote));
            }
            sb.append("# Strings in ").append(displayName);
            if (!filterLower.isEmpty()) sb.append(" (filter=\"").append(filterLower).append("\")");
            sb.append("\n");
            int endIdx = Math.min(startOffset + limit, matches.size());
            for (int i = startOffset; i < endIdx; i++) {
                sb.append(matches.get(i)).append("\n");
            }
            sb.append(String.format("\n(listed %d [%d..%d] of %d+ matching strings)\n",
                Math.max(0, endIdx - startOffset), startOffset, endIdx, matches.size()));
            return new String[] { "OK", sb.toString() };
        }

        if (action.equals("decompile")) {
            Function f = resolveFunction(target);
            if (f == null) {
                return new String[] { "ERR", "ERROR: Function not found for target '" + target + "'\n" };
            }
            List<String> ambig = new ArrayList<>(lastAmbiguousMatches);
            String code = decompileOne(f, decompTimeoutSec, 0);
            if (code == null) {
                return new String[] { "ERR", "ERROR: Decompilation failed for " + f.getName() + "\n" };
            }
            if (!ambig.isEmpty()) {
                code = "// Note: substring '" + target + "' matched multiple functions; other candidates: "
                    + String.join(", ", ambig) + "\n" + code;
            }
            return new String[] { "OK", code };
        }

        if (action.equals("disasm")) {
            int maxInst = Math.min(Math.max(limit, 1), 300);
            Function f = resolveFunction(target);
            if (f != null) {
                sb.append("# Disassembly (post-relocation): ").append(f.getName())
                  .append(" @ 0x").append(f.getEntryPoint().toString())
                  .append(" (elf_off=").append(formatElfOffset(f.getEntryPoint()))
                  .append(", size=").append(f.getBody().getNumAddresses()).append(")\n\n");
                InstructionIterator it = currentProgram.getListing().getInstructions(f.getBody(), true);
                int n = 0;
                while (it.hasNext() && n < maxInst) {
                    sb.append(formatInstructionLine(it.next(), f.getEntryPoint())).append("\n");
                    n++;
                }
                if (it.hasNext()) {
                    sb.append(String.format("... (truncated at %d instructions; pass higher limit up to 300)\n", maxInst));
                }
                return new String[] { "OK", sb.toString() };
            }
            Address addr = resolveAddress(target);
            if (addr == null) {
                return new String[] { "ERR", "ERROR: Function or address not found for target '" + target + "'\n" };
            }
            sb.append("# Disassembly (post-relocation) from 0x").append(addr.toString())
              .append(" (elf_off=").append(formatElfOffset(addr)).append(")\n\n");
            InstructionIterator it = currentProgram.getListing().getInstructions(addr, true);
            int n = 0;
            while (it.hasNext() && n < maxInst) {
                sb.append(formatInstructionLine(it.next(), addr)).append("\n");
                n++;
            }
            if (n == 0) {
                return new String[] { "ERR", "ERROR: No instructions decoded at 0x" + addr.toString() + "\n" };
            }
            return new String[] { "OK", sb.toString() };
        }

        if (action.equals("xrefs")) {
            Function f = resolveFunction(target);
            if (f != null) {
                sb.append("# XRefs for ").append(f.getName())
                  .append(" @ 0x").append(f.getEntryPoint().toString())
                  .append(" (elf_off=").append(formatElfOffset(f.getEntryPoint())).append(")\n\n");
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

            // Data / Symbol / Address XRefs fallback (supports DAT_..., symbols, Ghidra VA, or ELF offset)
            Address addr = resolveAddress(target);
            if (addr == null) {
                return new String[] { "ERR", "ERROR: Function, symbol, or address not found for target '" + target + "'\n" };
            }
            MemoryBlock blk = currentProgram.getMemory().getBlock(addr);
            String perms = blk == null ? "---"
                : ((blk.isRead() ? "r" : "-") + (blk.isWrite() ? "w" : "-") + (blk.isExecute() ? "x" : "-"));
            Symbol primary = currentProgram.getSymbolTable().getPrimarySymbol(addr);
            sb.append("# Data/Address XRefs for ").append(target)
              .append(" @ 0x").append(addr.toString())
              .append(" (elf_off=").append(formatElfOffset(addr))
              .append(", block=").append(blk != null ? blk.getName() : "none")
              .append(", perms=").append(perms).append(")\n");
            if (primary != null) {
                sb.append("Symbol: ").append(primary.getName()).append("\n");
            }
            String strPreview = extractPrintableStringAt(addr, 128);
            if (strPreview != null) {
                sb.append("String preview: \"").append(strPreview).append("\"\n");
            }
            sb.append("\n## Bytes Preview (up to 64B):\n").append(formatHexDump(addr, 64));

            sb.append("\n## Incoming References:\n");
            ReferenceIterator refsTo = currentProgram.getReferenceManager().getReferencesTo(addr);
            int n = 0;
            while (refsTo.hasNext() && n < limit) {
                Reference r = refsTo.next();
                Function caller = getFunctionContaining(r.getFromAddress());
                Instruction inst = currentProgram.getListing().getInstructionAt(r.getFromAddress());
                String instStr = inst != null ? ("  |  " + CodeUnitFormat.DEFAULT.getRepresentationString(inst)) : "";
                sb.append(String.format("- 0x%s (%s) [%s]%s\n",
                    r.getFromAddress().toString(),
                    caller != null ? caller.getName() : "data/unknown",
                    r.getReferenceType().getName(),
                    instStr));
                n++;
            }
            if (n == 0) {
                Data containing = getDataContaining(addr);
                if (containing != null && !containing.getAddress().equals(addr)) {
                    sb.append(String.format("(no direct refs at exact offset; checking containing data @ 0x%s)\n",
                        containing.getAddress().toString()));
                    ReferenceIterator cRefs = currentProgram.getReferenceManager().getReferencesTo(containing.getAddress());
                    while (cRefs.hasNext() && n < limit) {
                        Reference r = cRefs.next();
                        Function caller = getFunctionContaining(r.getFromAddress());
                        Instruction inst = currentProgram.getListing().getInstructionAt(r.getFromAddress());
                        String instStr = inst != null ? ("  |  " + CodeUnitFormat.DEFAULT.getRepresentationString(inst)) : "";
                        sb.append(String.format("- 0x%s (%s) [%s]%s\n",
                            r.getFromAddress().toString(),
                            caller != null ? caller.getName() : "data/unknown",
                            r.getReferenceType().getName(),
                            instStr));
                        n++;
                    }
                }
            }
            if (n == 0) {
                sb.append("(no incoming references found)\n");
            }
            return new String[] { "OK", sb.toString() };
        }

        return new String[] { "ERR", "ERROR: Unsupported action '" + action + "'\n" };
    }

    private static void writeUtf8(File file, String content) throws Exception {
        File tmp = new File(file.getPath() + ".tmp");
        Files.writeString(tmp.toPath(), content, StandardCharsets.UTF_8);
        try {
            Files.move(tmp.toPath(), file.toPath(),
                StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(tmp.toPath(), file.toPath(), StandardCopyOption.REPLACE_EXISTING);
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
                    String[] res = executeQuery(action, target, limit, displayName, decompTimeout, outDir);
                    writeUtf8(new File(outDir, qid + ".out"), res[0] + "\n" + res[1]);
                }
            } else if (args.length >= 4) {
                String[] res = executeQuery(args[0], args[1], Integer.parseInt(args[2]), currentProgram.getName(), 30, null);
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
