// Dump every function that calls into libSceVideoOut, decompiled.
// Runs under Ghidra headless:  analyzeHeadless <proj> <name> -import <elf> -postScript DumpVideoOut.java

import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.util.task.ConsoleTaskMonitor;

import java.io.PrintWriter;
import java.util.LinkedHashSet;
import java.util.Set;

public class DumpVideoOut extends GhidraScript {

    @Override
    public void run() throws Exception {
        Program prog = currentProgram;
        SymbolTable st = prog.getSymbolTable();
        PrintWriter out = new PrintWriter("C:/Users/Zcc09/ps5-lsfg/build-plugin/videout_dump.txt", "UTF-8");

        out.println("== externals mentioning VideoOut / flip / buffer ==");
        for (Symbol s : st.getAllSymbols(true)) {
            String n = s.getName();
            if (!s.isExternal()) continue;
            String ln = n.toLowerCase();
            if (ln.contains("videoout") || ln.contains("flip") || ln.contains("buffer"))
                out.println("EXT " + n + " @ " + s.getAddress());
        }

        Set<Function> targets = new LinkedHashSet<>();
        for (Symbol s : st.getAllSymbols(true)) {
            Address a = s.getAddress();
            if (a == null) continue;
            for (Reference r : prog.getReferenceManager().getReferencesTo(a)) {
                Function f = prog.getFunctionManager().getFunctionContaining(r.getFromAddress());
                if (f != null) targets.add(f);
            }
        }

        DecompInterface di = new DecompInterface();
        di.openProgram(prog);
        ConsoleTaskMonitor mon = new ConsoleTaskMonitor();

        for (Function f : targets) {
            out.println("\n\n===== FUNCTION " + f.getName() + " @ " + f.getEntryPoint() + " =====");
            DecompileResults res = di.decompileFunction(f, 60, mon);
            if (res != null && res.decompileCompleted()) {
                out.println(res.getDecompiledFunction().getC());
            } else {
                out.println("(decompile failed)");
            }
        }

        out.println("\n\n== functions found: " + targets.size());
        out.close();
        println("DumpVideoOut: wrote " + targets.size() + " functions");
    }
}
