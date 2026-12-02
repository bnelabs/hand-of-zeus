// Export stock Ghidra analysis without creating functions or applying names.
import java.io.PrintWriter;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;

public class ReadCalibrationEvidence extends GhidraScript {
    @Override
    public void run() throws Exception {
        try (PrintWriter out = new PrintWriter(getScriptArgs()[0])) {
            for (Function fn : currentProgram.getFunctionManager().getFunctions(true)) {
                out.printf("function\t%x%n", fn.getEntryPoint().getOffset());
            }
            for (Instruction insn : currentProgram.getListing().getInstructions(true)) {
                monitor.checkCancelled();
                for (Reference ref : insn.getReferencesFrom()) {
                    if (!ref.getToAddress().isMemoryAddress()) {
                        continue;
                    }
                    String mnemonic = insn.getMnemonicString();
                    boolean directCall = ref.getReferenceType().isCall() && !insn.getFlowType().isComputed()
                            && (mnemonic.equalsIgnoreCase("bl") || mnemonic.equalsIgnoreCase("blx"));
                    if (directCall || ref.getReferenceType().isData()) {
                        String kind = directCall ? "call" : "data";
                        out.printf("%s\t%x\t%x%n", kind, ref.getFromAddress().getOffset(),
                            ref.getToAddress().getOffset());
                    }
                }
            }
            if (getScriptArgs().length > 1) {
                var references = currentProgram.getReferenceManager();
                var sources = references.getReferenceSourceIterator((AddressSetView) null, true);
                while (sources.hasNext()) {
                    monitor.checkCancelled();
                    var source = sources.next();
                    if (currentProgram.getListing().getInstructionContaining(source) != null) {
                        continue;
                    }
                    for (Reference ref : references.getReferencesFrom(source)) {
                        if (ref.getToAddress().isMemoryAddress() && ref.getReferenceType().isData()) {
                            out.printf("data_slot\t%x\t%x%n", source.getOffset(),
                                ref.getToAddress().getOffset());
                        }
                    }
                }
            }
        }
    }
}
