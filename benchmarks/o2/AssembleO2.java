// Assemble and execute synthetic automotive ISA programs with Ghidra.
//@category Verification

import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.plugin.assembler.Assembler;
import ghidra.app.plugin.assembler.Assemblers;
import ghidra.app.plugin.assembler.sleigh.sem.AssemblyResolvedPatterns;
import ghidra.app.script.GhidraScript;
import ghidra.framework.Application;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Locale;
import java.util.StringJoiner;

public class AssembleO2 extends GhidraScript {
    private static final HexFormat HEX = HexFormat.of();

    @Override
    public void run() throws Exception {
        Path folder = Path.of(getScriptArgs()[0]);
        Address base = currentProgram.getMemory().getMinAddress();
        currentProgram.getMemory().getBlock(base).setExecute(true);
        Assembler assembler = Assemblers.getAssembler(currentProgram);
        println("O2VERSION\t" + Application.getApplicationVersion());
        try (var files = Files.list(folder)) {
            for (Path fixture : files.filter(p -> p.toString().endsWith(".plan")).sorted().toList()) {
                try {
                    assembleFixture(assembler, base, fixture);
                } catch (Exception error) {
                    println("O2ERROR\t" + fixture.getFileName() + "\t" + error);
                }
            }
        }
    }

    private void assembleFixture(Assembler assembler, Address base, Path plan) throws Exception {
        String name = plan.getFileName().toString().replaceFirst("\\.plan$", "");
        byte[] image = new byte[512];
        var addresses = new ArrayList<Integer>();
        var runs = new ArrayList<String[]>();
        int end = 0;
        for (String line : Files.readAllLines(plan)) {
            if (line.isBlank()) {
                continue;
            }
            String[] fields = line.split("\\t", -1);
            if (fields[0].equals("run")) {
                runs.add(fields);
                continue;
            }
            int offset = fields[1].equals("+") ? end : Integer.parseUnsignedInt(fields[1], 16);
            if (offset < end) {
                throw new IllegalArgumentException("Overlapping fixture rows at " + name + "+" + fields[1]);
            }
            byte[] bytes;
            switch (fields[0]) {
                case "insn" -> {
                    bytes = assemble(assembler, base.add(offset), fields[2], fields[3]);
                    addresses.add(offset);
                }
                case "data" -> bytes = HEX.parseHex(fields[2]);
                default -> throw new IllegalArgumentException("Unknown fixture row " + fields[0]);
            }
            System.arraycopy(bytes, 0, image, offset, bytes.length);
            end = offset + bytes.length;
        }

        clearListing(base, base.add(image.length - 1));
        currentProgram.getMemory().setBytes(base, image);
        for (int offset : addresses) {
            Address pc = base.add(offset);
            disassemble(pc);
            var decoded = getInstructionAt(pc);
            if (decoded == null) {
                throw new IllegalStateException("Ghidra failed to decode " + name + " at " + pc);
            }
            println("O2INSN\t" + name + "\t" + pc + "\t" + HEX.formatHex(decoded.getBytes())
                + "\t" + decoded.getMnemonicString().toLowerCase(Locale.ROOT) + "\t" + decoded);
        }

        byte[] fixture = Arrays.copyOf(image, end);
        Files.write(plan.resolveSibling(name + ".bin"), fixture);
        println("O2SHA\t" + name + "\t" + HEX.formatHex(MessageDigest.getInstance("SHA-256").digest(fixture)));
        for (int i = 0; i < runs.size(); ++i) {
            try {
                execute(name, i, base, fixture, addresses.getLast(), runs.get(i));
            } catch (Exception error) {
                println("O2ERROR\t" + name + "[" + i + "]\t" + error);
            }
        }
    }

    private byte[] assemble(Assembler assembler, Address pc, String text, String selector) throws Exception {
        if (selector.isEmpty()) {
            return assembler.assembleLine(pc, text);
        }
        for (var result : assembler.resolveLine(pc, text)) {
            if (!(result instanceof AssemblyResolvedPatterns encoding)) {
                continue;
            }
            var pattern = encoding.getInstruction();
            byte[] bytes = pattern.fillMask().getValsAll();
            if (selector.startsWith("op=") && pattern.readMaskBytes(0, 1) == 0xff
                    && Byte.toUnsignedInt(bytes[0]) == Integer.parseInt(selector.substring(3), 16)) {
                return bytes;
            }
            if (selector.startsWith("len=") && bytes.length == Integer.parseInt(selector.substring(4))) {
                return bytes;
            }
        }
        throw new IllegalArgumentException("No Ghidra encoding for " + text + " (" + selector + ")");
    }

    @SuppressWarnings("removal")
    private void execute(String name, int index, Address base, byte[] image, int last, String[] fields) throws Exception {
        var entry = base.add(Integer.parseUnsignedInt(fields[1], 16));
        var stop = base.add(switch (fields[2]) {
            case "end" -> image.length;
            case "return" -> last;
            default -> Integer.parseUnsignedInt(fields[2], 16);
        });
        int maxSteps = Integer.parseInt(fields[3]);
        var emulator = new EmulatorHelper(currentProgram);
        try {
            boolean hcs12 = currentProgram.getLanguageID().getIdAsString().equals("HCS-12:BE:24:default");
            if (hcs12) {
                // EmulatorHelper omits the segmentop defined in Ghidra's HCS12.pspec.
                emulator.registerCallOtherCallback("segment", new BreakCallBack() {
                    @Override
                    public boolean pcodeCallback(PcodeOpRaw op) {
                        var state = emulate.getMemoryState();
                        state.setValue(op.getOutput(), state.getValue(op.getInput(1)) ^ state.getValue(op.getInput(2)));
                        return true;
                    }
                });
                emulator.writeMemory(toAddr(hcs12Bank3d(base.getOffset())), image);
            }
            emulator.writeRegister(emulator.getPCRegister(), entry.getOffset());
            for (String seed : splitList(fields[4])) {
                String[] reg = seed.split("=", 2);
                emulator.writeRegister(reg[0], Long.parseUnsignedLong(reg[1], 16));
            }
            String[] memory = splitList(fields[6]);
            for (String seed : memory) {
                String[] region = seed.split("=", 2);
                long address = Long.parseUnsignedLong(region[0], 16);
                byte[] data = HEX.parseHex(region[1]);
                emulator.writeMemory(toAddr(address), data);
                if (hcs12 && address < 0x4000) {
                    emulator.writeMemory(toAddr(hcs12Bank3d(address)), data);
                }
            }
            int steps = 0;
            while (steps < maxSteps && !stop.equals(emulator.getExecutionAddress())) {
                if (!emulator.step(monitor)) {
                    throw new IllegalStateException(emulator.getExecutionAddress() + ": " + emulator.getLastError());
                }
                ++steps;
            }
            if (!stop.equals(emulator.getExecutionAddress())) {
                throw new IllegalStateException("Expected stop " + stop + ", reached " + emulator.getExecutionAddress());
            }
            var registers = new StringJoiner(",");
            for (String reg : splitList(fields[5])) {
                registers.add(reg + "=" + emulator.readRegister(reg).toString(16));
            }
            var results = new StringJoiner(",");
            for (String seed : memory) {
                String[] region = seed.split("=", 2);
                var addr = toAddr(Long.parseUnsignedLong(region[0], 16));
                results.add(region[0] + "=" + HEX.formatHex(emulator.readMemory(addr, region[1].length() / 2)));
            }
            println("O2RUN\t" + name + "\t" + index + "\t" + steps + "\t" + stop + "\t"
                + registers + "\t" + results + "\tend");
        } finally {
            emulator.dispose();
        }
    }

    private static long hcs12Bank3d(long address) {
        // The Ghidra S12C language projects the fixed 0x0000–0x3fff window through page 0x3d.
        return (0x3dL << 14) | (address & 0x3fff);
    }

    private static String[] splitList(String list) {
        return list.isEmpty() ? new String[0] : list.split(",");
    }
}
