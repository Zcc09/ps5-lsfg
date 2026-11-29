// Decompile callers of specific NID imports (PS5 symbol names are NIDs).
// rKBUtgRrtbk = sceVideoOutRegisterBuffers2
// j8xl+92A0q4 = sceVideoOutSubmitEopFlip
// w3BY+tAEiQY = sceVideoOutRegisterBuffers
// U46NwOiJpys = sceVideoOutSubmitFlip

import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.util.task.ConsoleTaskMonitor;

import java.io.PrintWriter;
import java.util.LinkedHashSet;
import java.util.Set;

public class DumpVideoOut2 extends GhidraScript {

    private static final String[] NIDS = {
        "rKBUtgRrtbk",   // RegisterBuffers2
        "j8xl+92A0q4",   // SubmitEopFlip
        "w3BY+tAEiQY",   // RegisterBuffers
        "U46NwOiJpys",   // SubmitFlip
    };

    @Override
    public void run() throws Exception {
        Program prog = currentProgram;
        SymbolTable st = prog.getSymbolTable();
        PrintWriter out = new PrintWriter("C:/Users/Zcc09/ps5-lsfg/build-plugin/videout2.txt", "UTF-8");

        out.println("== all external symbols ==");
        for (Symbol s : st.getAllSymbols(true)) {
            if (s.isExternal()) out.println("EXT " + s.getName() + " @ " + s.getAddress());
        }

        Set<Function> targets = new LinkedHashSet<>();
        out.println("\n== NID matches ==");
        for (Symbol s : st.getAllSymbols(true)) {
            String n = s.getName();
            for (String nid : NIDS) {
                if (n.contains(nid)) {
                    Address a = s.getAddress();
                    out.println("MATCH " + nid + " -> " + n + " @ " + a);
                    for (Reference r : prog.getReferenceManager().getReferencesTo(a)) {
                        Function f = prog.getFunctionManager().getFunctionContaining(r.getFromAddress());
                        out.println("   ref from " + r.getFromAddress() + (f != null ? (" in " + f.getName()) : ""));
                        if (f != null) targets.add(f);
                    }
                }
            }
        }

        DecompInterface di = new DecompInterface();
        di.openProgram(prog);
        ConsoleTaskMonitor mon = new ConsoleTaskMonitor();

        for (Function f : targets) {
            out.println("\n\n===== FUNCTION " + f.getName() + " @ " + f.getEntryPoint() + " =====");
            DecompileResults res = di.decompileFunction(f, 90, mon);
            if (res != null && res.decompileCompleted()) out.println(res.getDecompiledFunction().getC());
            else out.println("(decompile failed)");
        }
        out.println("\n== functions: " + targets.size());
        out.close();
        println("DumpVideoOut2: " + targets.size() + " functions");
    }
}
