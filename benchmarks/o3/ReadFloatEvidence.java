import java.io.PrintWriter;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.HexFormat;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emu.PcodeEmulator;
import ghidra.pcode.exec.PcodeArithmetic.Purpose;
import ghidra.pcode.exec.PcodeExecutorStatePiece.Reason;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.RegisterValue;

// Export stock analysis after it completes. The selectors do not seed or retype functions.
public class ReadFloatEvidence extends GhidraScript {
    @Override
    public void run() throws Exception {
        var args = getScriptArgs();
        var decompiler = new DecompInterface();
        var extents = new HashMap<Long, byte[]>();
        try (var out = new PrintWriter(args[0])) {
            if (!decompiler.openProgram(currentProgram)) {
                throw new IllegalStateException("Decompiler unavailable");
            }
            for (int i = 2; i < args.length; i++) {
                monitor.checkCancelled();
                String[] extent = args[i].split(":");
                var start = toAddr(Long.parseUnsignedLong(extent[0], 16));
                int size = Integer.parseUnsignedInt(extent[1], 16);
                var end = start.add(size - 1);
                if (!args[1].equals("-")) {
                    extents.put(start.getOffset(), getBytes(start, size));
                }
                var rows = currentProgram.getListing().getInstructions(new AddressSet(start, end), true);
                while (rows.hasNext()) {
                    var insn = rows.next();
                    out.printf("instruction\t%x\t%s\t%d%n", insn.getAddress().getOffset(),
                        insn.getMnemonicString(), insn.getLength());
                }
                var fn = currentProgram.getFunctionManager().getFunctionAt(start);
                if (fn == null) {
                    continue;
                }
                out.printf("function\t%x%n", start.getOffset());
                var result = decompiler.decompileFunction(fn, 45, monitor);
                if (result.decompileCompleted()) {
                    String source = result.getDecompiledFunction().getC();
                    String encoded = Base64.getEncoder().encodeToString(source.getBytes(StandardCharsets.UTF_8));
                    out.printf("pseudocode\t%x\t%s%n", start.getOffset(), encoded);
                }
            }
            if (!args[1].equals("-")) {
                for (String line : Files.readAllLines(Path.of(args[1]))) {
                    monitor.checkCancelled();
                    String[] data = line.split("\t", -1);
                    emulate(out, data, extents.get(Long.parseUnsignedLong(data[1], 16)));
                }
            }
        } finally {
            decompiler.dispose();
        }
    }

    private void emulate(PrintWriter out, String[] data, byte[] code) throws Exception {
        String id = data[0];
        long entry = Long.parseUnsignedLong(data[1], 16);
        long stop = 0x20000000L;
        var emu = new PcodeEmulator(currentProgram.getLanguage());
        var thread = emu.newThread("firmware");
        var state = thread.getState();
        var arithmetic = thread.getArithmetic();
        try {
            thread.overrideCounter(toAddr(entry));
            thread.overrideContext(new RegisterValue(currentProgram.getRegister("TMode"), BigInteger.ONE));
            state.setVar(toAddr(entry), code.length, true, code);
            state.setVar(currentProgram.getRegister("lr"), arithmetic.fromConst(stop | 1, 4));
            for (String item : data[2].split(",")) {
                var assignment = item.split("=", 2);
                var register = currentProgram.getRegister(assignment[0]);
                state.setVar(register, arithmetic.fromConst(Long.parseUnsignedLong(assignment[1], 16), register.getMinimumByteSize()));
            }
            for (String item : data[3].split(",")) {
                var assignment = item.split("=", 2);
                var address = toAddr(Long.parseUnsignedLong(assignment[0], 16));
                byte[] bytes = HexFormat.of().parseHex(assignment[1]);
                state.setVar(address, bytes.length, true, bytes);
            }
            for (int steps = 0; thread.getCounter().getOffset() != stop && steps < 512; steps++) {
                thread.stepInstruction();
            }
            if (thread.getCounter().getOffset() != stop) {
                out.printf("runtime\t%s\terror\tdid not reach the return sentinel%n", id);
                return;
            }
            var values = new ArrayList<String>();
            for (String key : data[4].split(",")) {
                if (key.contains("/")) {
                    var range = key.split("/", 2);
                    var address = toAddr(Long.parseUnsignedLong(range[0], 16));
                    values.add(HexFormat.of().formatHex(state.getVar(address, Integer.parseInt(range[1]), true, Reason.INSPECT)));
                } else {
                    byte[] value = state.getVar(currentProgram.getRegister(key), Reason.INSPECT);
                    values.add(Long.toUnsignedString(arithmetic.toLong(value, Purpose.INSPECT), 16));
                }
            }
            out.printf("runtime\t%s\treturned\t%s%n", id, String.join(",", values));
        } catch (RuntimeException failure) {
            out.printf("runtime\t%s\terror\t%s%n", id, failure.toString().replaceAll("[\\r\\n\\t]+", " "));
        }
    }
}
