// Assemble and execute synthetic instructions with Ghidra for the O1.5 comparison.
//@category Verification

import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.plugin.assembler.Assembler;
import ghidra.app.plugin.assembler.Assemblers;
import ghidra.app.plugin.assembler.sleigh.sem.AssemblyResolvedPatterns;
import ghidra.app.script.GhidraScript;
import ghidra.framework.Application;
import ghidra.program.model.address.Address;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;

public class AssembleO15 extends GhidraScript {
    private static final HexFormat HEX = HexFormat.of();

    @Override
    public void run() throws Exception {
        Path folder = Path.of(getScriptArgs()[0]);
        var assembler = Assemblers.getAssembler(currentProgram);
        var base = currentProgram.getMemory().getMinAddress();
        var code = currentProgram.getMemory().getBlock(base);
        code.setExecute(true);
        println("O15VERSION\t" + Application.getApplicationVersion());
        try (var files = Files.list(folder)) {
            for (Path fixture : files.filter(p -> p.toString().endsWith(".plan")).sorted().toList()) {
                assembleFixture(assembler, base, fixture);
            }
        }
    }

    private void assembleFixture(Assembler assembler, Address base, Path plan) throws Exception {
        String name = plan.getFileName().toString().replaceFirst("\\.plan$", "");
        byte[] image = new byte[256];
        int end = 0;
        var instructionStarts = new ArrayList<Integer>();
        var runs = new ArrayList<String[]>();
        for (String line : Files.readAllLines(plan)) {
            if (line.isBlank()) {
                continue;
            }
            String[] fields = line.split("\\t");
            if (fields[0].equals("run")) {
                runs.add(fields);
                continue;
            }
            int offset = Integer.parseUnsignedInt(fields[1], 16);
            if (offset < end) {
                throw new IllegalArgumentException("Overlapping fixture rows at " + name + "+" + fields[1]);
            }
            byte[] bytes;
            if (fields[0].equals("data")) {
                bytes = HEX.parseHex(fields[2]);
            } else if (fields[0].equals("insn")) {
                bytes = assemble(assembler, base.add(offset), fields[2], fields.length == 4 ? fields[3] : "");
                instructionStarts.add(offset);
            } else {
                throw new IllegalArgumentException("Unknown fixture row " + fields[0]);
            }
            System.arraycopy(bytes, 0, image, offset, bytes.length);
            end = offset + bytes.length;
        }

        clearListing(base, base.add(image.length - 1));
        currentProgram.getMemory().setBytes(base, image);
        for (int offset : instructionStarts) {
            var pc = base.add(offset);
            disassemble(pc);
            var decoded = getInstructionAt(pc);
            if (decoded == null) {
                throw new IllegalStateException("Ghidra failed to decode " + name + " at " + pc);
            }
            println("O15INSN\t" + name + "\t" + pc + "\t" + HEX.formatHex(decoded.getBytes())
                + "\t" + decoded.getMnemonicString().toLowerCase(java.util.Locale.ROOT));
        }

        byte[] fixture = Arrays.copyOf(image, end);
        Files.write(plan.resolveSibling(name + ".bin"), fixture);
        println("O15SHA\t" + name + "\t" + HEX.formatHex(MessageDigest.getInstance("SHA-256").digest(fixture)));
        for (int i = 0; i < runs.size(); ++i) {
            execute(name, i, base, runs.get(i));
        }
    }

    private byte[] assemble(Assembler assembler, Address at, String instruction, String selector)
            throws Exception {
        if (selector.isEmpty()) {
            return assembler.assembleLine(at, instruction);
        }
        for (var result : assembler.resolveLine(at, instruction)) {
            if (!(result instanceof AssemblyResolvedPatterns encoding)) {
                continue;
            }
            var pattern = encoding.getInstruction();
            byte[] bytes = pattern.fillMask().getValsAll();
            if (selector.startsWith("op=") && pattern.readMaskBytes(0, 1) == 0xff
                    && Byte.toUnsignedInt(bytes[0]) == Integer.parseUnsignedInt(selector.substring(3), 16)) {
                return bytes;
            }
            if (selector.startsWith("len=") && bytes.length == Integer.parseInt(selector.substring(4))) {
                return bytes;
            }
        }
        throw new IllegalArgumentException("No matching Ghidra encoding for " + instruction + " (" + selector + ")");
    }

    @SuppressWarnings("removal")
    private void execute(String name, int index, Address entry, String[] fields) throws Exception {
        // Stop before the return so the library's target-specific return userop is unnecessary.
        var stop = entry.add(Integer.parseUnsignedInt(fields[1], 16));
        var memory = toAddr(Long.parseUnsignedLong(fields[3], 16));
        byte[] initial = HEX.parseHex(fields[4]);
        var emulator = new EmulatorHelper(currentProgram);
        try {
            emulator.writeRegister(emulator.getPCRegister(), entry.getOffset());
            emulator.writeMemory(memory, initial);
            if (!fields[5].equals("-")) {
                emulator.writeRegister(fields[5], Long.parseUnsignedLong(fields[6], 16));
            }
            for (int step = 0; step < 64 && !stop.equals(emulator.getExecutionAddress()); ++step) {
                if (!emulator.step(monitor)) {
                    throw new IllegalStateException("Ghidra emulation failed for " + name + ": " + emulator.getLastError());
                }
            }
            if (!stop.equals(emulator.getExecutionAddress())) {
                throw new IllegalStateException("Ghidra failed to reach the return in " + name);
            }
            println("O15RUN\t" + name + "\t" + index + "\t" + emulator.readRegister(fields[2]).toString(16)
                + "\t" + HEX.formatHex(emulator.readMemory(memory, initial.length))
                + "\t" + emulator.readRegister(fields[7]).toString(16));
        } finally {
            emulator.dispose();
        }
    }
}
