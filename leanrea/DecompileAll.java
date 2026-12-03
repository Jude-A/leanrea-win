//Decompile functions to one C file. Args: <out.c> [nameRegex]  (e.g. FUN_140045ba8|main)
//@category leanrea
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.Function;
import java.io.*;

public class DecompileAll extends GhidraScript {
	@Override
	public void run() throws Exception {
		String[] a = getScriptArgs();
		String out = a.length > 0 ? a[0] : currentProgram.getExecutablePath() + ".c";
		String re = a.length > 1 ? a[1] : ".*";
		DecompInterface d = new DecompInterface();
		d.openProgram(currentProgram);
		int n = 0;
		try (PrintWriter w = new PrintWriter(new FileWriter(out))) {
			for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
				if (monitor.isCancelled()) break;
				if (f.isThunk() || !f.getName().matches(re)) continue;
				DecompileResults r = d.decompileFunction(f, 60, monitor);
				if (!r.decompileCompleted()) continue;
				w.println("// " + f.getName() + " @ " + f.getEntryPoint());
				w.println(r.getDecompiledFunction().getC());
				n++;
			}
		}
		d.dispose();
		println("DecompileAll: " + n + " functions -> " + out);
	}
}
