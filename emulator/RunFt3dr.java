// Execute the stock FT3DR images from their hardware reset vectors.
import ghidra.app.script.GhidraScript;
import ghidra.app.util.PseudoInstruction;
import ghidra.pcode.emu.BytesPcodeThread;
import ghidra.pcode.emu.PcodeEmulator;
import ghidra.pcode.emu.PcodeEmulationCallbacks;
import ghidra.pcode.emu.PcodeThread;
import ghidra.pcode.emu.SleighInstructionDecoder;
import ghidra.pcode.exec.BytesPcodeExecutorState;
import ghidra.pcode.exec.BytesPcodeExecutorStatePiece;
import ghidra.pcode.exec.BytesPcodeExecutorStateSpace;
import ghidra.pcode.exec.PcodeExecutionException;
import ghidra.pcode.exec.PcodeExecutorState;
import ghidra.pcode.exec.PcodeExecutorStatePiece.Reason;
import ghidra.pcode.exec.PcodeProgram;
import ghidra.pcode.exec.PcodeFrame;
import ghidra.pcode.exec.PcodeUseropLibrary;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.pcode.exec.PcodeStateCallbacks;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.Instruction;
import ghidra.program.util.DefaultLanguageService;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.lang.classfile.ClassFile;
import java.lang.classfile.CodeBuilder;
import java.lang.constant.ClassDesc;
import java.lang.constant.MethodTypeDesc;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.BitSet;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import javax.imageio.ImageIO;

import static java.lang.constant.ConstantDescs.CD_int;
import static java.lang.constant.ConstantDescs.CD_long;
import static java.lang.constant.ConstantDescs.CD_void;
import static java.lang.constant.ConstantDescs.CD_Object;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Objects;
import java.util.StringJoiner;

public class RunFt3dr extends GhidraScript {
    enum Chip {
        MAIN("h8sx:BE:32:advanced", 0, 0x100000, ByteOrder.BIG_ENDIAN),
        SUB("RX:LE:32:RXv2", 0xffc00000L, 0x400000, ByteOrder.LITTLE_ENDIAN);

        final String language;
        final long base;
        final int size;
        final ByteOrder order;

        Chip(String language, long base, int size, ByteOrder order) {
            this.language = language;
            this.base = base;
            this.size = size;
            this.order = order;
        }

        long normalize(long address) {
            return this == MAIN ? address & 0xffffffL : address & 0xffffffffL;
        }

        boolean flash(long address) {
            return address >= base && address - base < size;
        }

        boolean ram(long address) {
            return this == MAIN
                ? address >= 0xfee000L && address < 0xffc000L
                : address < 0x80000 || address >= 0x07000000 && address < 0x07200000;
        }

        boolean peripheral(long address) {
            return this == MAIN ? address >= 0xff8000L && !ram(address)
                : address >= 0x80000L && !ram(address) && !flash(address);
        }
    }

    enum Key {
        VM(0xffff4c, 0), AB(0xffff4c, 1), GM(0xffff4c, 2), X(0xffff4c, 3),
        BAND(0xffff4c, 4), DISP(0xffff4c, 5), BACK(0xffff4c, 6),
        MONI(0xffff4e, 4), SQL(0xffff4e, 5), POWER(0xffff4e, 6), PTT(0xffff4e, 7);

        final long address;
        final int mask;

        Key(long address, int bit) {
            this.address = address;
            this.mask = 1 << bit;
        }
    }

    record KeyEvent(long step, Key key, boolean down) {}
    record KeySample(Key key, long pc, long address, int port) {}
    record TouchPoint(int x, int y) {}

    enum Encoder {
        DIAL(7, 3), VOL(10, 1);

        final int irq;
        final int dataMask;

        Encoder(int irq, int dataBit) {
            this.irq = irq;
            dataMask = 1 << dataBit;
        }
    }

    record EncoderTurn(Encoder encoder, boolean clockwise) {}

    enum Receiver { A, B }

    static final long SIM_RX_A_FREQUENCY = 0xffc100;
    static final long SIM_RX_B_FREQUENCY = 0xffc104;
    static final long SIM_PLL_LOCK = 0xffc108;
    static final long SIM_TOUCH_TAP = 0xffc10c;
    static final long SIM_MAIN_TICKS = 0xffc110;
    static final long SIM_RX_AUDIO_ELIGIBILITY = 0xffc114;
    static final long SIM_FOUNDRY_SCAN_EVENT = 0xffc118;
    static final long SIM_FOUNDRY_SCAN_VIEW = 0xffc11c;
    static final long SIM_PACKET_RX = 0xffc120;
    static final long SIM_PACKET_RX_ACK = 0xffc12c;
    static final long SIM_PACKET_RX_SOURCES = 0xffc130;
    static final long SIM_TOUCH_CONTACT = 0xffca00;
    static final long SIM_PACKET_RX_TEXT = 0xffc140;
    static final long SIM_BLE_KISS_STATE = 0xffc1e0;
    static final long SIM_BLE_KISS_STANDALONE_STATE = 0xffc1e1;
    static final long SIM_RX_ACCESSORY = 0xffc1e4;
    static final long SIM_SCAN_CONFIG = 0xffc1f0;
    static final long SIM_SCAN_ACTIVE_CONFIG = 0xffc1f4;
    static final long SIM_SCAN_SLOTS = 0xffc1f8;
    static final long SIM_DMR_RX = 0xffc200;
    static final long SIM_DMR_RX_ACK = 0xffc20c;
    static final long SIM_DMR_RX_TEXT = 0xffc220;
    static final long SIM_DMR_VOICE = 0xffc2c0;
    static final long SIM_BT_SESSION = 0xffc300;
    static final long SIM_BT_RESPONSE = 0xffc320;

    static boolean supportedReceiveFrequency(long hz) {
        return hz >= 144_000_000 && hz < 148_000_000 || hz >= 430_000_000 && hz < 450_000_000;
    }

    static boolean supportedPllFrequency(long hz) {
        return supportedReceiveFrequency(hz) || hz == 148_000_000 || hz == 450_000_000;
    }

    record DetectorInput(int rssi, int noise, int frequencyHz) {
        DetectorInput {
            if (rssi < 0 || rssi > 255 || noise < 0 || noise > 255) {
                throw new IllegalArgumentException("RSSI and noise samples must be between 0 and 255");
            }
            if (frequencyHz != 0 && !supportedPllFrequency(frequencyHz)) {
                throw new IllegalArgumentException("Carrier frequency is outside the simulated receive bands");
            }
        }
    }

    static final class Beeper {
        static final int CLOCK_HZ = 16_000_000;
        static final int SAMPLE_RATE = 24_000;
        static final int TIMER_DIVIDER = 64;
        static final long CONTROL = 0xfffec0;
        static final long OUTPUT = 0xfffec3;
        static final long COMPARE = 0xfffec4;
        static final long COUNTER = 0xfffec8;
        private record Tone(int compare, long start, long end) {}

        final ArrayDeque<Tone> tones = new ArrayDeque<>();
        int compare = -1;
        long start;
        long events;
        long sequence;

        void refresh(Bus bus) {
            int control = (int) bus.readWord(CONTROL, 2);
            // The stock firmware cascades timers 2 and 3, clearing at compare A and toggling TMO3.
            int value = control == 0x0c02 && (bus.raw(OUTPUT) & 15) == 3
                ? (int) bus.readWord(COMPARE, 2) : -1;
            if (value == compare) return;
            long step = bus.cpu.steps;
            if (compare >= 0 && step > start) {
                if (tones.size() == 32) tones.removeFirst();
                tones.addLast(new Tone(compare, start, step));
                events++;
            }
            compare = value;
            start = step;
        }

        void publish(Path directory, boolean complete) throws IOException {
            if (tones.isEmpty() || (!complete && compare >= 0)) return;
            if (complete) {
                Tone following = null;
                for (var iterator = tones.descendingIterator(); iterator.hasNext();) {
                    Tone earlier = iterator.next();
                    if (following != null && following.start() - earlier.end() > CLOCK_HZ / 4) {
                        while (tones.getFirst() != following) tones.removeFirst();
                        break;
                    }
                    following = earlier;
                }
            }
            long beginning = tones.getFirst().start();
            long end = Math.min(tones.getLast().end(), beginning + 2L * CLOCK_HZ);
            int count = (int) ((end - beginning) * SAMPLE_RATE / CLOCK_HZ);
            if (count == 0) {
                tones.clear();
                return;
            }
            ByteBuffer wave = ByteBuffer.allocate(44 + count * 2).order(ByteOrder.LITTLE_ENDIAN);
            wave.put("RIFF".getBytes(StandardCharsets.US_ASCII)).putInt(36 + count * 2);
            wave.put("WAVEfmt ".getBytes(StandardCharsets.US_ASCII)).putInt(16).putShort((short) 1).putShort((short) 1);
            wave.putInt(SAMPLE_RATE).putInt(SAMPLE_RATE * 2).putShort((short) 2).putShort((short) 16);
            wave.put("data".getBytes(StandardCharsets.US_ASCII)).putInt(count * 2);
            Tone tone = tones.pollFirst();
            double filtered = 0;
            for (int i = 0; i < count; i++) {
                long step = beginning + (long) i * CLOCK_HZ / SAMPLE_RATE;
                while (tone != null && step >= tone.end()) tone = tones.pollFirst();
                int level = 0;
                if (tone != null && step >= tone.start()) {
                    long ticks = (step - tone.start()) / TIMER_DIVIDER;
                    int period = tone.compare() + 1;
                    int lowCompare = tone.compare() & 255;
                    long within = ticks % period;
                    long toggles = ticks / period * (1 + (tone.compare() >>> 8));
                    if (within > lowCompare) toggles += 1 + (within - lowCompare - 1) / 256;
                    level = (toggles & 1) == 0 ? -4200 : 4200;
                }
                filtered += 0.35 * (level - filtered);
                wave.putShort((short) filtered);
            }
            tones.clear();
            Path temporary = directory.resolve("beep.tmp");
            Files.write(temporary, wave.array());
            Files.move(temporary, directory.resolve("beep.wav"), StandardCopyOption.ATOMIC_MOVE,
                StandardCopyOption.REPLACE_EXISTING);
            sequence++;
        }
    }

    // Two AK1574s on the H8 Port E three-wire serial bus. Only the receive PLL is modeled.
    static class Ak1574Bus {
        static final int PORTE = 0xffff4d;
        static final int PEDR = 0xffff5d;
        static final int PEDDR = 0xfffb8d;
        static final int PEICR = 0xfffb9d;
        static final int SELECT_A = 0x80;
        static final int SELECT_B = 0x40;
        static final int SELECTS = SELECT_A | SELECT_B;
        static final int CLOCK = 4;
        static final int DATA = 8;
        static final int OUTPUTS = SELECTS | CLOCK | DATA;
        static final long REFERENCE = 57_600_000;
        static final int[][] FREQUENCY_ORDER = {
            {0x26, 0x27, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07},
            {0x28, 0x29, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17}
        };

        final Synth[] chips = { new Synth(), new Synth() };
        int previous = SELECTS;
        int receivedBits;
        int word;
        int malformed;
        int mailboxWrites;

        static class Synth {
            final int[] registers = new int[128];
            final int[] progress = new int[2];
            final long[] programmedLo = new long[2];
            final List<Integer> startupFrames = new ArrayList<>(14);
            int frames;
            int commits;
            long activeLo;
            long readyAt;
            boolean holdUnlocked;

            boolean locked(long now) {
                return activeLo != 0 && !holdUnlocked && now >= readyAt;
            }

            void write(int word) {
                frames++;
                if (startupFrames.size() < 14) startupFrames.add(word);
                int address = word >> 8;
                int value = word & 255;
                if (address == 0x2b && value == 0x4a) {
                    Arrays.fill(registers, 0);
                    Arrays.fill(progress, 0);
                    Arrays.fill(programmedLo, 0);
                    return;
                }
                registers[address] = value;
                for (int bank = 0; bank < FREQUENCY_ORDER.length; bank++) {
                    int[] order = FREQUENCY_ORDER[bank];
                    int next = progress[bank];
                    if (address == order[next]) {
                        if (next + 1 == order.length) {
                            programmedLo[bank] = frequency(order);
                            commits++;
                            progress[bank] = 0;
                        } else {
                            progress[bank]++;
                        }
                    } else {
                        progress[bank] = address == order[0] ? 1 : 0;
                    }
                }
            }

            long frequency(int[] order) {
                int mult = registers[order[0]] & 63;
                int r = registers[order[1]] & 63;
                if (r < 1 || r > 50) return 0;
                long reference = REFERENCE * mult;
                if (mult == 1 ? r != 1 : mult < 6 || mult > 50
                        || reference < 350_000_000 || reference > 505_000_000) return 0;
                if (reference < 10_000_000L * r || reference > 60_000_000L * r) return 0;
                int frac = (registers[order[2]] & 127) << 8 | registers[order[3]];
                int modulus = (registers[order[4]] & 127) << 8 | registers[order[5]];
                int band = registers[order[6]];
                int div = (band >> 4) & 7;
                int integer = (band & 1) << 8 | registers[order[7]];
                if (div < 1 || div > 5 || integer < 28 || integer > 336
                        || modulus < 2 || frac >= modulus) return 0;
                long numerator = reference * (integer * (long) modulus + frac);
                long denominator = r * (long) modulus;
                boolean highVco = (band & 0x80) != 0;
                long minimum = highVco ? 2_100_000_000L : 1_500_000_000L;
                long maximum = highVco ? 3_365_000_000L : 2_100_000_000L;
                if (numerator < minimum * denominator || numerator > maximum * denominator) return 0;
                denominator <<= div;
                return (numerator + denominator / 2) / denominator;
            }
        }

        void summarize(StringBuilder out) {
            for (Receiver receiver : Receiver.values()) {
                Synth chip = chips[receiver.ordinal()];
                out.append("Receive PLL ").append(receiver).append(" startup:");
                for (int word : chip.startupFrames) out.append(String.format(" %04x", word));
                out.append('\n');
            }
        }

        void pins(Board board, int latch, int direction) {
            // Inactive selects are pulled high while the firmware preloads the GPIO latch.
            int port = (latch & direction & OUTPUTS) | (SELECTS & ~direction);
            int before = previous;
            previous = port;
            int selection = port & SELECTS;
            int priorSelection = before & SELECTS;
            if (selection != priorSelection) {
                if (priorSelection == SELECT_A || priorSelection == SELECT_B) {
                    if (selection == SELECTS && (port & CLOCK) == 0
                            && receivedBits == 16 && (word & 0x8000) == 0) {
                        Receiver receiver = priorSelection == SELECT_B ? Receiver.A : Receiver.B;
                        apply(board, receiver, word);
                    } else {
                        malformed++;
                    }
                } else if (selection == 0) {
                    malformed++;
                }
                receivedBits = 0;
                word = 0;
            }
            if (selection == SELECTS || selection == 0 || selection != priorSelection) return;
            if ((before & CLOCK) == 0 && (port & CLOCK) != 0) {
                if (((port ^ before) & DATA) != 0) malformed++;
                word = (word << 1) | ((port & DATA) != 0 ? 1 : 0);
                receivedBits++;
            }
        }

        void apply(Board board, Receiver receiver, int word) {
            Synth chip = chips[receiver.ordinal()];
            int priorCommits = chip.commits;
            chip.write(word);
            if (board.receiveTonePins != null && (chip.progress[0] != 0 || chip.progress[1] != 0))
                board.receiveTonePins.invalidate(receiver);
            if (board.foundryDmr != null && (chip.progress[0] != 0 || chip.progress[1] != 0))
                board.foundryDmr.invalidate(receiver);
            if (board.foundryPacket != null && (chip.progress[0] != 0 || chip.progress[1] != 0)) {
                board.foundryPacket.gap(receiver);
            }
            // The receive validation fixture uses software selection and power-down control.
            int control = chip.registers[1];
            int bank = control & 1;
            int output = chip.registers[0x0f + bank * 0x10];
            long lo = (control & 0x0e) == 4 && (output & 0x98) == 0x10
                ? chip.programmedLo[bank] : 0;
            if (lo != chip.activeLo || chip.commits != priorCommits) {
                chip.readyAt = board.main.steps + 4096;
                if (board.foundryPacket != null) board.foundryPacket.gap(receiver);
            }
            chip.activeLo = lo;
            int intermediate = receiver == Receiver.A ? 58_050_000 : 57_150_000;
            long highInjection = lo - intermediate;
            long lowInjection = lo + intermediate;
            board.tune(receiver, supportedPllFrequency(highInjection) ? highInjection
                : supportedPllFrequency(lowInjection) ? lowInjection : 0);
        }
    }

    // Observe acknowledged clean-room snapshots for integration tests.
    static class ConsolePackets {
        private static final int SETTINGS_FRAME_BYTES = 49;
        private static final int NATIVE_FRAME_BYTES = 94;
        private static final int NATIVE_NOTES_FRAME_BYTES = 218;
        private static final int NATIVE_RADIO_FRAME_BYTES = 229;
        private static final int NATIVE_WORKFLOW_FRAME_BYTES = 237;
        private static final int NATIVE_BLUETOOTH_FRAME_BYTES = 241;
        private static final int NATIVE_HOME_INDICATORS_FRAME_BYTES = 242;
        private static final int NATIVE_SUPPLY_FRAME_BYTES = 243;
        private static final int NATIVE_HUNT_FRAME_BYTES = 262;
        private static final int NATIVE_SKETCH_FRAME_BYTES = 264;
        private static final int NATIVE_GRID_FRAME_BYTES = 265;
        private static final int NATIVE_PAGED_MEMORY_FRAME_BYTES = 446;
        private static final int NATIVE_DMR_CALLER_FRAME_BYTES = 454;
        private static final int NATIVE_DMR_METADATA_FRAME_BYTES = 498;
        private static final int NATIVE_MEMORY_BANK_FRAME_BYTES = 590;
        private final int[] payload = new int[NATIVE_MEMORY_BANK_FRAME_BYTES];
        private int nibble = -1;
        private int high;
        private boolean dropNativeAck, holdNativeAck;
        private int marker;
        private int compactFault;
        private int[] retryFrame;
        int[] acknowledged = new int[0];
        int[] nativeView = new int[0];
        int nativeAcks;
        int nativeDroppedAcks;
        int nativeIdenticalRetries;
        int nativeWireBytes, nativeFrameMarker;
        int compactFaults;
        int pendingPttFrames, carrierPttFrames;
        private final ArrayDeque<long[]> wireEvidence = "1".equals(System.getenv("FT3DR_SIM_TRACE_VIEW"))
            ? new ArrayDeque<>() : null;
        private long wireStarted;
        private long wireStartedNanos;
        private long nativeWireStartedNanos;
        private long nativeWireAckNanos;
        private final boolean timeTouch = "1".equals(System.getenv("FT3DR_SIM_TRACE_TOUCH_LATENCY"));

        String wireStatus() {
            return wireEvidence == null ? "" : ",\"native_wire_events\":" + Arrays.deepToString(wireEvidence.toArray())
                + ",\"native_ptt_frames\":[" + pendingPttFrames + "," + carrierPttFrames + "]";
        }

        private void noteWire(int event, long step, long lcdWrites) {
            if (wireEvidence == null) return;
            int bytes = nibble / 2;
            int seq = marker == 0xe1 ? 0 : 1;
            int[] view = marker == 0xe4 ? unpackSnapshot(bytes) : Arrays.copyOfRange(payload, seq + 1, bytes - 1);
            if (view == null) return;
            int index = -1, hz = 0;
            if (view[0] == 0 && view.length > 73) {
                index = view[73];
                for (int offset = 6; offset < 10; offset++) hz = (hz << 8) | view[offset];
            } else if (view[0] == 5 && view.length >= 11) {
                index = view[3];
                for (int offset = 7; offset < 11; offset++) hz = (hz << 8) | view[offset];
            }
            if (wireEvidence.size() == 72) wireEvidence.removeFirst();
            wireEvidence.add(new long[]{event, step, wireStarted, marker, payload[seq], view[0], index, hz,
                                       2L * bytes + 1, lcdWrites});
        }

        int fromMain(int value, long step, long lcdWrites) {
            if (value == 0xe1 || value == 0xe3 || value == 0xe4) {
                nibble = 0;
                marker = value;
                wireStarted = step;
                if (timeTouch) wireStartedNanos = System.nanoTime();
            } else if (value > 15 || nibble >= payload.length * 2) {
                nibble = -1;
            } else if (nibble >= 0) {
                if (marker == 0xe3 && (compactFault == 1 && nibble >= 6 && nibble == (payload[0] + 3) * 2 - 1
                    || compactFault == 2 && nibble == 1)
                    || marker == 0xe4 && compactFault == 3 && nibble >= 7 && (nibble & 1) == 1
                    && payload[(nibble >> 1) - 1] == 0 && nibble < (payload[0] + 2) * 2) {
                    value ^= 1;
                    compactFault = 0;
                    compactFaults++;
                }
                if ((nibble & 1) == 0) high = value << 4;
                else payload[nibble >> 1] = high | value;
                nibble++;
                if (wireEvidence != null && (marker == 0xe1 ? nibble == 2 * NATIVE_PAGED_MEMORY_FRAME_BYTES
                    : nibble >= 8 && nibble == 2 * (payload[0] + 3))) noteWire(1, step, lcdWrites);
            }
            return value;
        }

        void armNativeAckDrop() {
            dropNativeAck = true;
        }

        private static int compactLength(int page) {
            return switch (page) {
                case 5 -> 171;    // Packet history
                case 6 -> 22;     // Channel editor
                case 9 -> 9;      // Receive frequency and repeater offset keypad
                case 21 -> 2;    // Satellite preview
                case 22, 23 -> 4; // Shortcut picker or slot entry
                case 24 -> 8;    // Wideband
                case 25 -> 14;   // Wideband entry
                case 26 -> 9;    // Satellite tracking
                case 27 -> 15;   // DMR receive settings editor
                case 28 -> 25;   // DMR contact and receive-group directory
                default -> 0;
            };
        }

        boolean fromSub(int value, long step, long lcdWrites) {
            int bytes = nibble / 2;
            int sequenceIndex = marker == 0xe1 ? 0 : 1;
            if (nibble < 0 || (nibble & 1) != 0 || value != (0x80 | payload[sequenceIndex])) return false;
            boolean nativeFrame;
            if (marker != 0xe1) {
                if (bytes < 4 || bytes != payload[0] + 3) return false;
                if (marker == 0xe3 && payload[0] != compactLength(payload[2])) return false;
                nativeFrame = true;
            } else {
                nativeFrame = bytes == NATIVE_FRAME_BYTES || bytes == NATIVE_NOTES_FRAME_BYTES
                    || bytes == NATIVE_RADIO_FRAME_BYTES || bytes == NATIVE_WORKFLOW_FRAME_BYTES
                    || bytes == NATIVE_BLUETOOTH_FRAME_BYTES || bytes == NATIVE_HOME_INDICATORS_FRAME_BYTES
                    || bytes == NATIVE_SUPPLY_FRAME_BYTES || bytes == NATIVE_HUNT_FRAME_BYTES
                    || bytes == NATIVE_SKETCH_FRAME_BYTES || bytes == NATIVE_GRID_FRAME_BYTES
                    || bytes == NATIVE_PAGED_MEMORY_FRAME_BYTES || bytes == NATIVE_DMR_CALLER_FRAME_BYTES
                    || bytes == NATIVE_DMR_METADATA_FRAME_BYTES || bytes == NATIVE_MEMORY_BANK_FRAME_BYTES;
                if (!nativeFrame && bytes != SETTINGS_FRAME_BYTES && bytes != 20 && (bytes < 33 || bytes > 36))
                    return false;
            }
            int checksum = 0;
            for (int index = 0; index < bytes; index++) checksum ^= payload[index];
            if (checksum != 0) return false;
            int[] unpacked = marker == 0xe4 ? unpackSnapshot(bytes) : null;
            if (marker == 0xe4 && unpacked == null) return false;
            if (nativeFrame) noteWire(dropNativeAck || holdNativeAck ? 3 : 2, step, lcdWrites);
            nibble = -1;
            if (nativeFrame) {
                if (dropNativeAck || holdNativeAck) {
                    dropNativeAck = false;
                    retryFrame = Arrays.copyOf(payload, bytes);
                    nativeDroppedAcks++;
                    return true;
                }
                if (retryFrame != null) {
                    if (Arrays.equals(retryFrame, 0, retryFrame.length, payload, 0, bytes)) nativeIdenticalRetries++;
                    retryFrame = null;
                }
                nativeAcks++;
                nativeWireBytes = bytes * 2 + 1;
                nativeFrameMarker = marker;
                nativeView = unpacked != null ? unpacked : Arrays.copyOfRange(payload, sequenceIndex + 1, bytes - 1);
                if (marker == 0xe3) nativeView = expandEditorView(nativeView);
                if (wireEvidence != null && nativeView.length > 259 && nativeView[0] == 0 && (nativeView[239] & 1) != 0) {
                    int state = nativeView[259] >> 5;
                    if (state == 2) pendingPttFrames++;
                    if (state == 3) carrierPttFrames++;
                }
                if (timeTouch) {
                    nativeWireStartedNanos = wireStartedNanos;
                    nativeWireAckNanos = System.nanoTime();
                }
            } else if (!Arrays.equals(acknowledged, 0, acknowledged.length, payload, 1, bytes - 1)) {
                acknowledged = Arrays.copyOfRange(payload, 1, bytes - 1);
            }
            return false;
        }

        // Keep the simulator's editor diagnostics on the same field offsets across wire formats.
        private static int[] expandEditorView(int[] compact) {
            if (compact.length != 22 && compact.length != 9) return compact;
            if (compact[0] != 6 && compact[0] != 9) return compact;
            var full = new int[NATIVE_PAGED_MEMORY_FRAME_BYTES - 2];
            System.arraycopy(compact, 0, full, 0, 2);
            if (compact[0] == 6) {
                System.arraycopy(compact, 2, full, 56, 16);
                full[72] = compact[18];
                System.arraycopy(compact, 19, full, 87, 3);
            } else {
                System.arraycopy(compact, 2, full, 153, 6);
                full[87] = compact[8] != 0 ? 2 : 5;
            }
            return full;
        }

        private int[] unpackSnapshot(int bytes) {
            int[] snapshot = new int[NATIVE_DMR_METADATA_FRAME_BYTES - 2];
            int next = 0;
            for (int index = 2; index < bytes - 1; index++) {
                if (next == snapshot.length) return null;
                int value = payload[index];
                if (value != 0) snapshot[next++] = value;
                else {
                    if (++index == bytes - 1) return null;
                    int zeros = payload[index];
                    if (zeros == 0 || zeros > snapshot.length - next) return null;
                    next += zeros;
                }
            }
            if (next == snapshot.length) return snapshot;
            return next == NATIVE_PAGED_MEMORY_FRAME_BYTES - 2 || next == NATIVE_DMR_CALLER_FRAME_BYTES - 2
                ? Arrays.copyOf(snapshot, next) : null;
        }
    }

    static class MainRuntimeSerial {
        private static final long CONTROL = 0xfffe92;
        private static final long TX_DATA = 0xfffe93;
        private static final long STATUS = 0xfffe94;
        private static final long RX_DATA = 0xfffe95;
        private static final int CAPACITY = 256;
        private final int transmitWindow = Math.clamp(
            Integer.parseInt(System.getenv().getOrDefault("FT3DR_SIM_RUNTIME_SCI4_TX_WINDOW", "256")), 1, CAPACITY);
        private final ArrayDeque<Integer> arrival = new ArrayDeque<>();
        private final ArrayDeque<Integer> outgoing = new ArrayDeque<>();
        private int generation;
        private boolean attached;
        private boolean discardReply;
        private int sampledStatus;
        private boolean transmitStaged;
        private int transmitByte;
        private long received;
        private long transmitted;
        private long dropped;
        private long lastReceivedStep;
        private long lastTransmittedStep;
        private long firstMarkedTransmitStep = -1;

        private int status(Bus bus) {
            int control = bus.raw(CONTROL);
            boolean ready = (control & 0x20) == 0 || !attached || discardReply || outgoing.size() < transmitWindow;
            boolean full = attached && (control & 0x20) != 0 && !arrival.isEmpty();
            return (ready ? 0x84 : 0) | (full ? 0x40 : 0);
        }

        void read(Bus bus, long address, byte[] value) {
            if (value.length != 1) return;
            if (address == STATUS) {
                sampledStatus = status(bus);
                value[0] = (byte) sampledStatus;
            } else if (address == RX_DATA && (status(bus) & 0x40) != 0) {
                value[0] = (byte) (int) arrival.element();
            }
        }

        void write(Bus bus, long address, byte[] value) {
            if (value.length != 1) return;
            if (address == TX_DATA && (bus.raw(CONTROL) & 0x20) != 0 && (status(bus) & 0x80) != 0) {
                transmitByte = Byte.toUnsignedInt(value[0]);
                transmitStaged = true;
            } else if (address == STATUS) {
                int acknowledged = sampledStatus & ~value[0];
                if ((acknowledged & 0x40) != 0 && !arrival.isEmpty()) {
                    arrival.remove();
                    received++;
                    lastReceivedStep = bus.cpu.steps;
                }
                if ((acknowledged & 0x80) != 0 && transmitStaged) {
                    if (!attached || discardReply) dropped++;
                    else outgoing.add(transmitByte);
                    transmitted++;
                    lastTransmittedStep = bus.cpu.steps;
                    if (firstMarkedTransmitStep == 0) firstMarkedTransmitStep = lastTransmittedStep;
                    transmitStaged = false;
                }
                sampledStatus = 0;
            } else if (address == CONTROL && (value[0] & 0x20) == 0) {
                transmitStaged = false;
            }
        }

        int connectedGeneration() { return attached ? generation : 0; }

        void clearWire() {
            arrival.clear();
            outgoing.clear();
            transmitStaged = false;
            sampledStatus = 0;
            firstMarkedTransmitStep = -1;
        }

        String command(String[] fields) {
            if (fields[1].equals("status") && fields.length == 3) {
                return String.format("%s %d %d %d %d %d %d", attached ? "attached" : "detached", generation,
                    arrival.size(), outgoing.size(), received, transmitted, dropped);
            }
            if (fields[1].equals("observe") && fields.length == 3) {
                return String.format("%d %d %d %d %d %d", connectedGeneration(), received, transmitted,
                    dropped, lastReceivedStep, lastTransmittedStep);
            }
            if (fields[1].equals("attach") && fields.length == 3) {
                if (attached) return "busy";
                attached = true;
                discardReply = false;
                return Integer.toString(++generation);
            }
            if (fields.length < 4) return "invalid";
            if (!attached || generation != Integer.parseInt(fields[3])) return "stale";
            return switch (fields[1]) {
                case "timing" -> {
                    if (fields.length != 5) yield "invalid";
                    if (fields[4].equals("read")) yield Long.toString(firstMarkedTransmitStep);
                    if (!fields[4].equals("arm") || !arrival.isEmpty() || !outgoing.isEmpty()
                        || transmitStaged) yield "invalid";
                    firstMarkedTransmitStep = 0;
                    yield "ok";
                }
                case "detach" -> {
                    if (fields.length != 4) yield "invalid";
                    attached = false;
                    clearWire();
                    yield "ok";
                }
                case "push" -> {
                    if (fields.length != 5 || fields[4].length() > 128) yield "invalid";
                    byte[] data = java.util.HexFormat.of().parseHex(fields[4]);
                    if (arrival.size() + data.length > CAPACITY) yield "busy";
                    for (byte item : data) arrival.add(Byte.toUnsignedInt(item));
                    yield "ok";
                }
                case "take" -> {
                    if (fields.length != 5) yield "invalid";
                    int count = Integer.parseInt(fields[4]);
                    if (count < 1 || count > 64) yield "invalid";
                    byte[] data = new byte[Math.min(count, outgoing.size())];
                    for (int index = 0; index < data.length; index++) data[index] = (byte) (int) outgoing.remove();
                    yield data.length == 0 ? "empty" : java.util.HexFormat.of().formatHex(data);
                }
                case "drop" -> {
                    if (fields.length != 5 || !fields[4].matches("on|off")) yield "invalid";
                    discardReply = fields[4].equals("on");
                    yield "ok";
                }
                default -> "invalid";
            };
        }
    }

    static class WidebandReceive {
        static final long BASE = 0xffc400;
        static final int STRIDE = 32;
        static final int BROADCAST_AM = 1, BROADCAST_FM = 2, IF_AM = 3;
        static final int READY = 1, TUNED = 2, AUDIO = 4, REJECTED = 8, TIMED_OUT = 16;
        static final long DEADLINE_STEPS = 8_000_000;
        private static class Channel {
            int frequency, mode, request, requestedHz, requestedMode, readbackHz, readbackMode, loHz, status;
            boolean ownsPlayback;
            short[] pcm;
            int pcmPosition;
            long deadline;

            void retirePcm() {
                pcm = null;
                pcmPosition = 0;
            }
        }
        private final Channel[] channels = {new Channel(), new Channel()};

        private Channel channel(long address) {
            return channels[(int) ((address - BASE) / STRIDE)];
        }

        boolean contains(long address, int size) {
            return size == 4 && address >= BASE && address < BASE + 2 * STRIDE && (address & 3) == 0;
        }

        private static boolean admitted(int receiver, int mode, int frequency) {
            return switch (mode) {
                case BROADCAST_AM -> receiver == 0 && frequency >= 520_000 && frequency <= 1_710_000;
                case BROADCAST_FM -> receiver == 0 && frequency >= 76_000_000 && frequency < 108_000_000;
                case IF_AM -> (frequency >= 108_000_000 && frequency <= 136_995_000)
                    || (receiver == 0 && frequency >= 1_800_000 && frequency <= 30_000_000);
                default -> false;
            };
        }

        void write(long address, int value, long steps) {
            Channel channel = channel(address);
            switch ((int) ((address - BASE) % STRIDE)) {
                case 0 -> channel.frequency = value;
                case 4 -> channel.mode = value;
                case 8 -> {
                    if (value == 0 || Integer.compareUnsigned(value, channel.request) <= 0) return;
                    channel.request = value;
                    channel.ownsPlayback = true;
                    channel.retirePcm();
                    channel.requestedHz = channel.frequency;
                    channel.requestedMode = channel.mode;
                    channel.readbackHz = channel.readbackMode = channel.loHz = 0;
                    int receiver = (int) ((address - BASE) / STRIDE);
                    channel.status = admitted(receiver, channel.requestedMode, channel.requestedHz) ? READY : REJECTED;
                    channel.deadline = steps + DEADLINE_STEPS;
                }
                case 28 -> {
                    if (value != 0) return;
                    channel.ownsPlayback = false;
                    channel.retirePcm();
                    channel.status = channel.readbackHz = channel.readbackMode = channel.loHz = 0;
                }
                default -> { }
            }
        }

        private void expire(Channel channel, long steps) {
            if (channel.status == READY && steps >= channel.deadline) channel.status = READY | TIMED_OUT;
        }

        int read(long address, long steps) {
            Channel channel = channel(address);
            expire(channel, steps);
            return switch ((int) ((address - BASE) % STRIDE)) {
                case 0 -> channel.frequency;
                case 4 -> channel.mode;
                case 8 -> channel.request;
                case 12 -> channel.status;
                case 16 -> channel.readbackHz;
                case 20 -> channel.readbackMode;
                case 24 -> channel.loHz;
                case 28 -> channel.ownsPlayback ? channel.request : 0;
                default -> 0;
            };
        }

        String complete(int receiver, int token, int frequency, int mode, long steps) {
            Channel channel = channels[receiver];
            expire(channel, steps);
            if (channel.request != token || channel.requestedHz != frequency || channel.requestedMode != mode)
                return "stale";
            if (channel.status != READY) return "unavailable";
            channel.readbackHz = frequency;
            channel.readbackMode = mode;
            channel.loHz = mode == IF_AM ? frequency + (receiver == 0 ? 58_050_000 : 57_150_000) : 0;
            channel.status |= TUNED;
            return "ok";
        }

        String audio(int receiver, int token, int frequency, int mode, boolean valid) {
            Channel channel = channels[receiver];
            if (channel.request != token || channel.readbackHz != frequency || channel.readbackMode != mode)
                return "stale";
            if ((channel.status & TUNED) == 0) return "unavailable";
            if (valid) channel.status |= AUDIO;
            else {
                channel.status &= ~AUDIO;
                channel.retirePcm();
            }
            return "ok";
        }

        String loadPcm(int receiver, int token, int frequency, int mode, int rate, byte[] bytes) {
            Channel channel = channels[receiver];
            if (!channel.ownsPlayback || channel.request != token
                || channel.readbackHz != frequency || channel.readbackMode != mode) return "stale";
            if ((channel.status & TUNED) == 0) return "unavailable";
            if (rate != (mode == BROADCAST_FM ? 48_000 : 24_000)) return "invalid";
            int divisor = rate / 8_000;
            if (bytes.length < divisor * 2 || bytes.length > rate * 20 || bytes.length % (divisor * 2) != 0) return "invalid";
            short[] samples = new short[bytes.length / (divisor * 2)];
            for (int out = 0, input = 0; out < samples.length; out++) {
                int sum = 0;
                for (int window = 0; window < divisor; window++, input += 2)
                    sum += (short) (Byte.toUnsignedInt(bytes[input]) | bytes[input + 1] << 8);
                samples[out] = (short) (sum / divisor);
            }
            channel.pcm = samples;
            channel.pcmPosition = 0;
            return "ok";
        }

        int pcmPlaybackMask() {
            int mask = 0;
            for (int receiver = 0; receiver < channels.length; receiver++) {
                Channel channel = channels[receiver];
                if (channel.ownsPlayback && (channel.status & (TUNED | AUDIO)) == (TUNED | AUDIO)
                    && channel.pcm != null) {
                    mask |= 1 << receiver;
                }
            }
            return mask;
        }

        int mixSample(int receiver, int narrowSample) {
            Channel channel = channels[receiver];
            if (!channel.ownsPlayback) return narrowSample;
            if ((channel.status & (TUNED | AUDIO)) != (TUNED | AUDIO) || channel.pcm == null) return 0;
            int sample = channel.pcm[channel.pcmPosition++];
            if (channel.pcmPosition == channel.pcm.length) channel.pcmPosition = 0;
            return sample;
        }

        String command(String[] fields, long steps) {
            if (fields.length < 4) return "invalid";
            int receiver = Receiver.valueOf(fields[3]).ordinal();
            long base = BASE + receiver * STRIDE;
            if (fields[1].equals("status") && fields.length == 4)
                return String.format("%s %d %d %d %d %d", fields[3], read(base+8, steps), read(base+12, steps),
                    read(base+16, steps), read(base+20, steps), read(base+24, steps));
            if (fields.length < 7) return "invalid";
            int token = Integer.parseUnsignedInt(fields[4]);
            int frequency = Integer.parseInt(fields[5]);
            int mode = Integer.parseInt(fields[6]);
            if (fields[1].equals("complete") && fields.length == 7)
                return complete(receiver, token, frequency, mode, steps);
            if (fields[1].equals("audio") && fields.length == 8 && fields[7].matches("valid|mute"))
                return audio(receiver, token, frequency, mode, fields[7].equals("valid"));
            return "invalid";
        }
    }

    // Lifecycle model only. There is no sample generator, hardware connection, or RF output.
    // Only observe the broadcast front end and the two RF audio gains.
    static class RadioAudioTrace {
        private int port = 0xff, shift, clocks, receiveWord, receiveClocks;
        private int frontEnd = -1;
        private boolean validDac;

        static void note(long now, String device, String payload) {
            System.out.printf("RF AUDIO %d %s %s%n", now, device, payload);
        }

        void pins(Bus bus, long now) {
            int latch = bus.raw(ReceiveGainDac.PBDR);
            int outputs = bus.raw(ReceiveGainDac.PBDDR);
            int next = latch | ~outputs & 0xfc;
            int pd = bus.raw(0xffff5c) | ~bus.raw(0xfffb8c);
            int h = bus.raw(0xfffba4) | ~bus.raw(0xfffba8);
            int rtc = bus.raw(Ak1574Bus.PEDR) & bus.raw(Ak1574Bus.PEDDR) & 32;
            boolean sharedIdle = (pd & 128) != 0 && (h & 192) == 192 && rtc == 0;
            boolean rising = (next & 2) != 0 && (port & 2) == 0;
            boolean shiftDriven = (outputs & 3) == 3;
            if (rising) {
                if (shiftDriven) {
                    shift = (shift << 1 | (latch & 1)) & 0xfff;
                    clocks = Math.min(12, clocks + 1);
                } else clocks = 0;
            }

            if ((outputs & 128) != 0 && (next & 128) == 0 && ((port & 128) != 0 || rising)) {
                if (clocks == 12) {
                    int changed = frontEnd < 0 ? 0 : frontEnd ^ shift;
                    note(now, "Q1105", String.format("am=%d fm=%d other-change=%03x isolated=%b",
                        (shift >> 6) & 1, (shift >> 7) & 1, changed & 0xf3f,
                        (port & 128) != 0 && sharedIdle && (next & 0x7c) == 0x7c));
                    frontEnd = shift;
                } else note(now, "Q1105", "incomplete-shift");
            }

            if ((outputs & 16) != 0 && (next & 16) == 0) {
                if ((port & 16) != 0) {
                    receiveWord = receiveClocks = 0;
                    validDac = (port & 2) != 0;
                }
                validDac &= shiftDriven && sharedIdle && (next & 0xec) == 0xec;
                if (rising) {
                    receiveWord = (receiveWord << 1) | (latch & 1);
                    receiveClocks++;
                }
            } else if ((outputs & 16) != 0 && (port & 16) == 0) {
                int channel = receiveWord >> 8;
                if (validDac && receiveClocks == 12 && (next & 2) != 0) {
                    if (channel == 6 || channel == 5)
                        note(now, "Q1096", (channel == 6 ? "A " : "B ") + (receiveWord & 255));
                } else note(now, "Q1096", "rejected-frame");
            }
            port = next;
        }
    }

    static class SimulatedPtt {
        static final long BASE = 0xffc900;
        static final long HEADSET_BASE = 0xffc920;
        static final long LEASE = 32_000_000;
        private enum Outcome { IDLE, PENDING, GRANTED, RELEASED, UNAVAILABLE, EXPIRED, REJECTED }
        private final ArrayList<String> evidence = new ArrayList<>();
        private boolean discovered, pressed, available, keyed;
        private int resetGeneration = 1, serial, pressToken, requestToken, ackToken;
        private boolean grant;
        private long deadline;
        private Outcome outcome = Outcome.IDLE;
        private final boolean headsetEnabled = "1".equals(System.getenv("FT3DR_SIM_BT_PTT"));
        private boolean headsetHeld, headsetArmed, headsetRequest;
        private int headsetGeneration, headsetToken;
        private byte[] headsetPcm;
        private int staleStatusGeneration, staleStatusFlags, staleStatusToken, staleStatusReads;
        private long staleStatusUntil;
        private int reconnectOnAck;
        private int reconnectOnCancel;
        private long reconnectCancelPc;
        private boolean reconnectCancelWithOffer;
        private int releaseOnRequestRead;
        private long headsetCancelWrites;
        private String reconnectEvent = "empty";
        private final ArrayList<String> reconnectInstructions = new ArrayList<>();
        private int reconnectInstructionsRemaining;

        SimulatedPtt() { note(0, "reset-off"); }

        static boolean register(long address, int size) {
            return size == 4 && address >= BASE && address < BASE + 24 && (address & 3) == 0;
        }

        static boolean headsetRegister(long address, int size) {
            return size == 4 && address >= HEADSET_BASE && address < HEADSET_BASE + 24 && (address & 3) == 0;
        }

        private void note(long now, String event) {
            evidence.add(now + "," + resetGeneration + "," + requestToken + "," + event);
        }

        void key(boolean down, long now) {
            if (down == pressed) return;
            pressed = down;
            if (down) {
                if (headsetToken != 0) headsetArmed = false;
                headsetToken = 0;
                if (headsetRequest) retire(now, Outcome.RELEASED);
                if (discovered && now > 0) {
                    pressToken = nextToken();
                }
                note(now, "press");
            } else {
                retire(now, Outcome.RELEASED);
                note(now, "release");
            }
        }

        private int nextToken() {
            if (++serial == 0) ++serial;
            return serial;
        }

        void headsetLink(int generation, long now) {
            if (!headsetEnabled || headsetGeneration == generation) return;
            if (headsetRequest) retire(now, Outcome.RELEASED);
            headsetGeneration = generation;
            headsetToken = 0;
            headsetHeld = headsetArmed = false;
        }

        private int headsetFlags() {
            return (headsetHeld ? 1 : 0) | (headsetArmed ? 2 : 0) | (headsetRequest ? 4 : 0)
                | (headsetRequest && keyed ? 8 : 0);
        }

        long readHeadset(long address, long now) {
            if (!headsetEnabled) return 0;
            expire(now);
            int offset = (int) (address - HEADSET_BASE);
            // Bench-only register observations never enter the carrier or PCM backend.
            if (now < staleStatusUntil && staleStatusGeneration == headsetGeneration && headsetIdleForObservation()) {
                if (offset == 8) {
                    staleStatusReads++;
                    return staleStatusFlags;
                }
                if (offset == 16) return Integer.toUnsignedLong(staleStatusToken);
            }
            return switch (offset) {
                case 0 -> 1;
                case 4 -> Integer.toUnsignedLong(headsetGeneration);
                case 8 -> headsetFlags();
                case 12 -> Integer.toUnsignedLong(headsetToken);
                case 16 -> headsetRequest ? Integer.toUnsignedLong(requestToken) : 0;
                default -> 0;
            };
        }

        long readHeadset(Board board, long address, long now) {
            long value = readHeadset(address, now);
            if (address == HEADSET_BASE + 16 && reconnectOnAck != 0 && headsetGeneration == reconnectOnAck
                && headsetRequest && value != 0 && outcome == Outcome.PENDING) {
                int old = reconnectOnAck;
                reconnectOnAck = 0;
                reconnectHeadset(board, old, value, now);
            }
            if (address == HEADSET_BASE + 16 && releaseOnRequestRead != 0
                    && headsetRequest && value == Integer.toUnsignedLong(releaseOnRequestRead)
                    && board.main.pc() == 0xec70) {
                releaseOnRequestRead = 0;
                int generation = headsetGeneration;
                boolean wasKeyed = keyed;
                releaseHeadset(now);
                reconnectEvent = Integer.toUnsignedString(generation) + " " + Long.toUnsignedString(value)
                    + " " + (wasKeyed ? "carrier" : "pending") + " " + now;
                reconnectInstructionsRemaining = 40;
            }
            return value;
        }

        private void reconnectHeadset(Board board, int old, long token, long now) {
            int next = board.guestBluetooth.reconnectHeadset(board, old);
            reconnectEvent = Integer.toUnsignedString(old) + " " + Integer.toUnsignedString(next)
                + " " + Long.toUnsignedString(token) + " " + now;
            reconnectInstructionsRemaining = 24;
        }

        String headsetReconnectProbe(String[] fields, Board board) {
            if (fields[1].equals("reconnect-event") && fields.length == 3) return reconnectEvent;
            if (fields[1].equals("reconnect-instructions") && fields.length == 3)
                return reconnectInstructionsRemaining != 0 ? "busy" : String.join(" ", reconnectInstructions);
            if (fields[1].equals("cancel-writes") && fields.length == 3) return Long.toString(headsetCancelWrites);
            if (fields[1].equals("release-on-request-read") && fields.length == 5) {
                int generation = Integer.parseUnsignedInt(fields[3]);
                int token = Integer.parseUnsignedInt(fields[4]);
                if (!headsetRequest || generation != headsetGeneration || token == 0 || token != requestToken)
                    return "stale";
                reconnectOnAck = reconnectOnCancel = 0;
                releaseOnRequestRead = token;
                clearHeadsetProbe();
                return "ok";
            }
            boolean cancel = fields[1].equals("reconnect-on-cancel");
            boolean withOffer = cancel && fields.length == 6 && fields[5].equals("offer");
            if (cancel ? fields.length != 5 && !withOffer
                    : !fields[1].equals("reconnect-on-ack") || fields.length != 4) return "invalid";
            if (board.guestBluetooth == null || !headsetIdleForObservation() || !available) return "busy";
            int generation = Integer.parseUnsignedInt(fields[3]);
            if (generation != headsetGeneration) return "stale";
            reconnectOnAck = cancel ? 0 : generation;
            reconnectOnCancel = cancel ? generation : 0;
            releaseOnRequestRead = 0;
            reconnectCancelPc = cancel ? Long.decode(fields[4]) : 0;
            reconnectCancelWithOffer = withOffer;
            clearHeadsetProbe();
            return "ok";
        }

        private void clearHeadsetProbe() {
            reconnectEvent = "empty";
            reconnectInstructions.clear();
            reconnectInstructionsRemaining = 0;
        }

        private boolean headsetIdleForObservation() {
            return headsetEnabled && headsetGeneration != 0 && headsetToken == 0
                && requestToken == 0 && !pressed && !keyed;
        }

        String headsetObservation(String[] fields, long now) {
            if (fields[1].equals("observe-reads") && fields.length == 3) return Integer.toString(staleStatusReads);
            if (fields.length != 5 || !fields[1].equals("observe-stale")) return "invalid";
            if (!headsetIdleForObservation()) return "busy";
            int flags = switch (fields[3]) {
                case "pending" -> 5;
                case "carrier" -> 13;
                default -> 0;
            };
            int token = Integer.parseUnsignedInt(fields[4]);
            if (flags == 0 || token == 0) return "invalid";
            staleStatusGeneration = headsetGeneration;
            staleStatusFlags = flags;
            staleStatusToken = token;
            staleStatusReads = 0;
            staleStatusUntil = now + 6_000_000;
            return "ok";
        }

        void writeHeadset(Board board, long address, long value, long now) {
            if (!headsetEnabled || headsetGeneration == 0) return;
            expire(now);
            if (address == HEADSET_BASE + 20) headsetCancelWrites++;
            int replacementOffer = 0;
            if (address == HEADSET_BASE + 20 && reconnectOnCancel == headsetGeneration
                    && value == Integer.toUnsignedLong(headsetGeneration) && headsetToken != 0
                    && board.main.pc() == reconnectCancelPc) {
                int old = headsetGeneration;
                reconnectOnCancel = 0;
                reconnectHeadset(board, old, Integer.toUnsignedLong(headsetToken), now);
                if (reconnectCancelWithOffer && headsetGeneration != 0 && headsetGeneration != old) {
                    headsetHeld = headsetArmed = true;
                    replacementOffer = headsetToken = nextToken();
                }
            }
            if (address == HEADSET_BASE + 20 && value == Integer.toUnsignedLong(headsetGeneration)) {
                if (headsetToken != 0) headsetArmed = false;
                headsetToken = 0;
                if (headsetRequest) retire(now, Outcome.RELEASED);
            } else if (address == HEADSET_BASE + 16 && value != 0 && value == Integer.toUnsignedLong(headsetToken)
                    && headsetHeld && !pressed && requestToken == 0) {
                headsetArmed = false;
                startRequest(headsetToken, true, now);
                headsetToken = 0;
            }
            if (replacementOffer != 0) {
                reconnectEvent += " " + Integer.toUnsignedString(replacementOffer) + " "
                    + Integer.toUnsignedString(headsetToken);
            }
        }

        String headsetCommand(String[] fields, long now) {
            if (!headsetEnabled) return "unavailable";
            expire(now);
            if (fields[1].equals("state") && fields.length == 3) {
                return Integer.toUnsignedString(headsetGeneration) + " " + headsetFlags() + " "
                    + Integer.toUnsignedString(headsetToken) + " "
                    + (headsetRequest ? Integer.toUnsignedString(requestToken) : "0");
            }
            if (fields.length < 4) return "invalid";
            if (headsetGeneration == 0 || Integer.parseUnsignedInt(fields[3]) != headsetGeneration) return "stale";
            if (fields[1].equals("release") && fields.length == 4) {
                releaseHeadset(now);
                return "ok";
            }
            if (fields[1].equals("press") && fields.length == 4) {
                if (headsetHeld) return "held";
                headsetHeld = true;
                if (!headsetArmed) return "unarmed";
                if (pressed) {
                    headsetArmed = false;
                    return "blocked";
                }
                headsetToken = nextToken();
                return "ok";
            }
            boolean stagePcm = fields[1].equals("stage-pcm") && fields.length == 6;
            boolean takePcm = fields[1].equals("take-pcm") && fields.length == 5;
            if (!stagePcm && !takePcm) return "invalid";
            if (!headsetRequest || !keyed || Integer.parseUnsignedInt(fields[4]) != requestToken) return "stale";
            if (takePcm) {
                if (headsetPcm == null) return "empty";
                String result = java.util.HexFormat.of().formatHex(headsetPcm);
                headsetPcm = null;
                return result;
            }
            if (fields[5].length() != ReceiveVoice.PCM_FRAMES * 4) return "invalid";
            if (headsetPcm != null) return "busy";
            headsetPcm = java.util.HexFormat.of().parseHex(fields[5]);
            return "queued";
        }

        private void releaseHeadset(long now) {
            headsetHeld = false;
            headsetArmed = true;
            headsetToken = 0;
            if (headsetRequest) retire(now, Outcome.RELEASED);
        }

        private void retire(long now, Outcome why) {
            if (keyed) {
                keyed = false;
                note(now, "off-" + why.name().toLowerCase(Locale.ROOT));
            }
            if (requestToken != 0 || pressToken != 0) {
                outcome = why;
                note(now, "retire-" + why.name().toLowerCase(Locale.ROOT));
            }
            requestToken = pressToken = 0;
            headsetRequest = false;
            headsetPcm = null;
        }

        private void expire(long now) {
            if (requestToken != 0 && now >= deadline) retire(now, Outcome.EXPIRED);
        }

        void service(long now) {
            expire(now);
            if (ackToken == 0) return;
            boolean held = headsetRequest ? headsetHeld && headsetGeneration != 0 && !pressed : pressed;
            if (ackToken == requestToken && outcome == Outcome.PENDING && held && available) {
                if (grant) {
                    keyed = true;
                    outcome = Outcome.GRANTED;
                    note(now, "on-granted");
                } else retire(now, Outcome.REJECTED);
            } else {
                note(now, "stale-ack");
            }
            ackToken = 0;
        }

        long read(long address, long now) {
            expire(now);
            return switch ((int) (address - BASE)) {
                case 0 -> {
                    discovered = true;
                    yield 1;
                }
                case 4 -> resetGeneration;
                case 8 -> (pressed ? 1 : 0) | (available ? 2 : 0) | (keyed ? 4 : 0) |
                    (outcome.ordinal() << 8);
                case 12 -> Integer.toUnsignedLong(pressToken);
                case 16 -> Integer.toUnsignedLong(requestToken);
                default -> 0;
            };
        }

        void write(long address, long value, long now) {
            expire(now);
            if (address == BASE + 20 && value == 0) {
                if (!headsetRequest) retire(now, Outcome.RELEASED);
                return;
            }
            if (address != BASE + 16 || value == 0 || value != Integer.toUnsignedLong(pressToken)
                || !pressed || requestToken != 0) return;
            startRequest(pressToken, false, now);
            pressToken = 0;
        }

        private void startRequest(int token, boolean headset, long now) {
            requestToken = token;
            headsetRequest = headset;
            if (!available) {
                retire(now, Outcome.UNAVAILABLE);
                return;
            }
            deadline = now + LEASE;
            outcome = Outcome.PENDING;
            note(now, "pending");
        }

        String command(String[] fields, long now) {
            if (fields[1].equals("history") && fields.length == 3) return String.join(" ", evidence);
            if (fields[1].equals("state") && fields.length == 3) {
                return (pressed ? "1" : "0") + " " + Integer.toUnsignedString(pressToken) + " "
                    + Integer.toUnsignedString(requestToken) + " " + (keyed ? "1" : "0");
            }
            if (fields[1].equals("backend") && fields.length == 4) {
                if (!fields[3].equals("ready") && !fields[3].equals("unavailable")) return "invalid";
                available = fields[3].equals("ready");
                if (!available) {
                    if (headsetToken != 0) headsetArmed = false;
                    headsetToken = 0;
                    retire(now, Outcome.UNAVAILABLE);
                }
                note(now, available ? "backend-ready" : "backend-unavailable");
                return "ok";
            }
            if (fields[1].equals("reset") && fields.length == 3) {
                retire(now, Outcome.IDLE);
                if (++resetGeneration == 0) ++resetGeneration;
                discovered = available = false;
                headsetToken = 0;
                headsetArmed = false;
                outcome = Outcome.IDLE;
                note(now, "reset-off");
                return "ok";
            }
            if (fields[1].equals("ack") && fields.length == 5 &&
                (fields[4].equals("grant") || fields[4].equals("reject"))) {
                try {
                    int token = Integer.parseUnsignedInt(fields[3]);
                    if (token == 0) return "invalid";
                    if (ackToken != 0) return "busy";
                    ackToken = token;
                    grant = fields[4].equals("grant");
                    return "queued";
                } catch (NumberFormatException invalid) {
                    return "invalid";
                }
            }
            return "invalid";
        }
    }

    static class BroadcastTuner {
        private static final long PADR = 0xffff59, PADDR = 0xfffb89;
        private static final long PBDR = 0xffff5a, PBDDR = 0xfffb8a, PBICR = 0xfffb9a;
        private static final long PDDR = 0xffff5c, PDDDR = 0xfffb8c;
        private static final long PIDR = 0xfffba5, PIDDR = 0xfffba9;
        private static final int SDIO = 1, SCLK = 2;
        private static final int REG_SW = 8, RADIO_RST = 16, SEN = 128;
        private static final int CTS = 128, ERR = 64, STCINT = 1;
        private static final int FM = 0, AM = 1, OFF = -1;
        private static final long TICKS_PER_MS = 16_000;
        private static final int RESET_MIN_TICKS = 1600, RESET_QUIET_TICKS = 5;

        private final int[] args = new int[3];
        private int argsWritten;
        private final boolean tracing = "1".equals(System.getenv("FT3DR_SIM_BROADCAST_TRACE"))
            || "1".equals(System.getenv("FT3DR_SIM_RF_AUDIO_TRACE"));
        private boolean powered, resetReleased, selected, clock, previousRail;

        private void trace(long now, String event, int register, int value) {
            if (tracing) System.out.printf("BROADCAST GPIO %d %s %d %04x%n", now, event, register, value);
        }
        private long resetSince = -1, rise = -RESET_QUIET_TICKS;
        private int bits, control, data, replyBit, readEdges;
        private int trailing;
        private boolean accepted, reading, goodFrame;
        private int mode = OFF, pendingFrequency, frequency, lastCommand;
        private int muteBits, pendingMute = -1;
        private int writes, reads, framesRejected, commandsRejected, resets, tuneCount;
        private long readyAt, oscillatorAt, tuneAt;
        private boolean error, complete, reportedComplete, holdTune, mismatch, rejectTune;

        static boolean pinRegister(long address) {
            return address == PADR || address == PADDR || address == PBDR || address == PBDDR ||
                address == PDDR || address == PDDDR || address == PIDR || address == PIDDR ||
                address == Ak1574Bus.PEDR || address == Ak1574Bus.PEDDR ||
                address == 0xfffba4 || address == 0xfffba8;
        }

        private static boolean high(Bus bus, long latch, long direction, int pin) {
            return (bus.raw(latch) & bus.raw(direction) & pin) != 0;
        }

        void pins(Bus bus, long now) {
            int port = bus.raw(PBDR);
            int outputs = bus.raw(PBDDR);
            int effective = port | ~outputs;
            int d = bus.raw(PDDR) | ~bus.raw(PDDDR);
            int h = bus.raw(0xfffba4) | ~bus.raw(0xfffba8);
            boolean rtc = high(bus, Ak1574Bus.PEDR, Ak1574Bus.PEDDR, 32);
            if (bus.cpu.board.receiveGain != null)
                rtc |= bus.cpu.board.receiveGain.portE(bus.raw(Ak1574Bus.PEDR), bus.raw(Ak1574Bus.PEDDR)) != 0;
            boolean peersIdle = (effective & 0xfc) == 0xfc && (h & 0xc0) == 0xc0 && !rtc;
            pins(now, high(bus, PADR, PADDR, REG_SW), high(bus, PIDR, PIDDR, RADIO_RST),
                 (d & SEN) == 0, (port & outputs & SCLK) != 0, (outputs & SCLK) != 0,
                 (outputs & SDIO) != 0, (port & SDIO) != 0, peersIdle);
        }

        void pins(long now, boolean rail, boolean released, boolean select, boolean highClock,
                  boolean clockDriven, boolean dataDriven, boolean dataHigh, boolean peersIdle) {
            if (rail != previousRail) trace(now, "rail", 0, rail ? 1 : 0);
            previousRail = rail;
            boolean rising = highClock && !clock;
            if (rising) rise = now;
            if (!rail || !released) {
                if (powered || resetReleased) {
                    trace(now, "assert-reset", 0, 0);
                    clear();
                }
                if (!rail || resetSince < 0) resetSince = rail ? now : -1;
                powered = resetReleased = false;
            } else if (!resetReleased) {
                resetReleased = true;
                powered = resetSince >= 0 && now - resetSince >= RESET_MIN_TICKS &&
                    now - rise >= RESET_QUIET_TICKS;
                resetSince = -1;
                trace(now, "release-reset", 0, powered ? 1 : 0);
                if (powered) resets++;
            }
            if (powered) {
                if (select && !selected) {
                    if (trailing != 0) framesRejected++;
                    trailing = bits = control = data = replyBit = readEdges = 0;
                    reading = false;
                    goodFrame = peersIdle && clockDriven && !highClock && !rising;
                }
                if (select) {
                    goodFrame &= peersIdle && clockDriven;
                    if (rising) shift(now, dataDriven, dataHigh);
                } else if (selected) {
                    accepted = goodFrame && bits == 25 && (!reading || (readEdges == 16 && !dataDriven))
                        && peersIdle && clockDriven;
                    trailing = 1;
                }
                if (!select && trailing != 0) {
                    accepted &= peersIdle && clockDriven && (!reading || !dataDriven);
                    if (rising) trailing = 2;
                    if (trailing == 2 && !highClock) {
                        if (!accepted) {
                            trace(now, "rejected-frame", control & 15, bits);
                            framesRejected++;
                        } else if (reading) {
                            trace(now, "read", control & 15, data);
                            reads++;
                        } else {
                            trace(now, "write", control & 15, data);
                            writes++;
                            write(control & 15, data, now);
                        }
                        trailing = 0;
                    }
                }
            }
            selected = select;
            clock = highClock;
        }

        private void shift(long now, boolean dataDriven, boolean bit) {
            if (bits < 9) {
                goodFrame &= dataDriven;
                control = (control << 1) | (bit ? 1 : 0);
                if (bits == 8) {
                    reading = (control & 0x20) != 0;
                    int register = control & 15;
                    goodFrame &= (control & 0x1d0) == 0x140 && (reading ? register >= 8 : register <= 3);
                }
            } else if (bits < 25) {
                goodFrame &= reading != dataDriven;
                if (reading) {
                    if (bits == 9) data = response(control & 15, now);
                    replyBit = (data >> (24 - bits)) & 1;
                    readEdges++;
                } else {
                    data = (data << 1) | (bit ? 1 : 0);
                }
            } else {
                goodFrame = false;
            }
            bits++;
        }

        int portB(int pins, Bus bus) {
            if ((bus.raw(PBDDR) & SDIO) != 0 || (bus.raw(PBICR) & SDIO) == 0 ||
                !powered || !selected || !reading || !goodFrame || readEdges == 0)
                return pins;
            return (pins & ~SDIO) | replyBit;
        }

        private void clear() {
            argsWritten = trailing = frequency = pendingFrequency = lastCommand = 0;
            mode = OFF;
            muteBits = 0;
            pendingMute = -1;
            readyAt = oscillatorAt = tuneAt = 0;
            error = complete = reportedComplete = false;
        }

        private void update(long now) {
            if (pendingMute >= 0 && now >= readyAt) {
                muteBits = pendingMute;
                pendingMute = -1;
                trace(now, "hard-mute-effective", 0, muteBits);
            }
            if (pendingFrequency != 0 && !holdTune && now >= tuneAt) {
                frequency = pendingFrequency;
                pendingFrequency = 0;
                complete = true;
            }
        }

        private int response(int register, long now) {
            update(now);
            if (now < readyAt) return 0;
            return switch (register) {
                case 8 -> ((CTS | (error ? ERR : 0) | (reportedComplete ? STCINT : 0)) << 8)
                    | ((lastCommand == 0x22 || lastCommand == 0x42) && !error &&
                       pendingFrequency == 0 && ((mode == AM && frequency == 1000) ||
                           (mode == FM && frequency == 9950)) ? 1 : 0);
                case 9 -> (lastCommand == 0x22 || lastCommand == 0x42) && !error ? frequency + (mismatch && frequency != 0 ? 1 : 0) : 0;
                default -> 0;
            };
        }

        private void write(int register, int word, long now) {
            if (register > 0) {
                args[register - 1] = word;
                argsWritten |= 1 << (register - 1);
                return;
            }
            update(now);
            int command = word >> 8;
            int arg1 = word & 255;
            int arg23 = (argsWritten & 1) != 0 ? args[0] : 0;
            int propertyValue = (argsWritten & 2) != 0 ? args[1] : 0;
            boolean extra = ((argsWritten & 2) != 0 && args[1] != 0) ||
                ((argsWritten & 4) != 0 && args[2] != 0);
            argsWritten = 0;
            lastCommand = command;
            boolean rejected = rejectTune && (command == 0x20 || command == 0x40);
            if (rejected) rejectTune = false;
            if (command == 0x12 && arg23 == 0x4001) {
                trace(now, "hard-mute-request", 0, propertyValue);
                error = mode == OFF || now < readyAt || arg1 != 0 || propertyValue > 3;
                if (!error) pendingMute = propertyValue;
            } else {
                error = rejected || now < readyAt || extra || !execute(command, arg1, arg23, now);
            }
            if (error) commandsRejected++;
            readyAt = now + (error || command != 1 ? 1024 : 5 * TICKS_PER_MS);
        }

        private boolean execute(int command, int arg1, int arg23, long now) {
            switch (command) {
                case 0x01:
                    if (mode != OFF || (arg1 != 0x10 && arg1 != 0x11) || arg23 != 0x0500) return false;
                    mode = arg1 & 1;
                    oscillatorAt = now + 500 * TICKS_PER_MS;
                    return true;
                case 0x11:
                    if (mode == OFF || arg1 != 0) return false;
                    clear();
                    return true;
                case 0x20, 0x40:
                    boolean am = command == 0x40;
                    if (mode != (am ? AM : FM) || arg1 != 0 || now < oscillatorAt ||
                        arg23 < (am ? 520 : 7600) || arg23 > (am ? 1710 : 10800)) return false;
                    pendingFrequency = arg23;
                    tuneAt = now + (am ? 80 : 60) * TICKS_PER_MS;
                    complete = reportedComplete = false;
                    tuneCount++;
                    return true;
                case 0x14:
                    if (arg1 != 0 || mode == OFF) return false;
                    reportedComplete = complete;
                    return true;
                case 0x22, 0x42:
                    if (mode != (command == 0x42 ? AM : FM) || arg1 > 1) return false;
                    reportedComplete = complete;
                    if (arg1 == 1) complete = false;
                    return true;
                default:
                    return false;
            }
        }

        String pinsStatus(Bus bus) {
            return String.format("%d %d %d", high(bus, PADR, PADDR, REG_SW) ? 1 : 0,
                high(bus, PIDR, PIDDR, RADIO_RST) ? 1 : 0, high(bus, PDDR, PDDDR, SEN) ? 1 : 0);
        }

        String command(String[] fields, long now) {
            if (fields[1].equals("fail-tune") && fields.length == 4 && fields[3].equals("arm")) {
                rejectTune = true;
                return "ok";
            }
            if (fields[1].equals("stc") && fields.length == 4) {
                if (!fields[3].equals("hold") && !fields[3].equals("release")) return "invalid";
                holdTune = fields[3].equals("hold");
                return "ok";
            }
            if (fields[1].equals("readback") && fields.length == 4) {
                if (!fields[3].equals("match") && !fields[3].equals("mismatch")) return "invalid";
                mismatch = fields[3].equals("mismatch");
                return "ok";
            }
            if (!fields[1].equals("status") || fields.length != 3) return "invalid";
            update(now);
            return String.format("%d %d %d %d %d %d %d %d %d %d %d", powered ? 1 : 0,
                mode, now >= readyAt && powered ? 1 : 0, complete ? 1 : 0, frequency, pendingFrequency,
                resets, writes, reads, framesRejected, commandsRejected) + " " + tuneCount;
        }
    }

    static class ReceiveGainDac {
        static final int DATA = 0x01, CLOCK = 0x02, LOAD = 0x20;
        static final long PBDR = 0xffff5a, PBDDR = 0xfffb8a;
        private final int[] codes = new int[2];
        private final int[] commits = new int[2];
        private boolean armed, selected, valid, speaker;
        private boolean rtcSelected, resetAsserted;
        private int previous, word, clocks, malformed, otherSelectors;
        private int latch, direction, otherPinWrites;

        void sample(int port, int direction, boolean sharedInactive, boolean speakerOn, long now, boolean traceAudio) {
            boolean driven = (direction & (DATA | CLOCK | LOAD)) == (DATA | CLOCK | LOAD);
            boolean highLoad = (port & LOAD) != 0;
            boolean highClock = (port & CLOCK) != 0;
            if (driven && highLoad && !selected) armed = true;
            if (armed && driven && !highLoad && !selected) {
                selected = true;
                valid = (previous & CLOCK) != 0;
                speaker = speakerOn;
                word = clocks = 0;
            }
            if (selected) {
                valid &= driven && sharedInactive && speaker == speakerOn;
                if (!highLoad && highClock && (previous & CLOCK) == 0) {
                    word = (word << 1) | (port & DATA);
                    clocks++;
                }
                if (highLoad) {
                    if (!valid || !highClock || clocks != 12) malformed++;
                    else {
                        int selector = word >>> 8;
                        int receiver = selector == 0x2 ? 0 : selector == 0xc ? 1 : -1;
                        if (receiver < 0) otherSelectors++;
                        else {
                            codes[receiver] = word & 255;
                            commits[receiver]++;
                            if (traceAudio) RadioAudioTrace.note(now, "Q2061",
                                (receiver == 0 ? "A " : "B ") + codes[receiver]);
                        }
                    }
                    selected = false;
                    armed = driven;
                }
            }
            previous = port;
        }

        void guestPortB(int nextLatch, int nextDirection) {
            if ((((latch ^ nextLatch) | (direction ^ nextDirection)) & ~(DATA | CLOCK | LOAD)) != 0)
                otherPinWrites++;
            latch = nextLatch;
            direction = nextDirection;
        }

        String pins() { return String.format("%d %d %d", latch, direction, otherPinWrites); }

        int portB(int latch, int direction) {
            int pins = latch & direction | (0xdc | CLOCK | LOAD) & ~direction;
            return resetAsserted ? pins & ~0x40 : pins;
        }

        int portD(int latch, int direction) { return (latch | ~direction) & 0x80; }
        int portE(int latch, int direction) { return (latch & direction & 0x20) | (rtcSelected ? 0x20 : 0); }
        int portH(int latch, int direction) { return (latch | ~direction) & 0xc0; }

        void sharedBus(String condition) {
            rtcSelected = condition.equals("rtc");
            resetAsserted = condition.equals("reset");
            if (resetAsserted) codes[0] = codes[1] = 0;
        }

        int scale(int receiver, int sample) { return sample * codes[receiver] / 256; }

        String status() {
            return String.format("%d %d %d %d %d %d", codes[0], codes[1], commits[0], commits[1],
                malformed, otherSelectors);
        }
    }

    static class SatelliteTrackingInput {
        static final long BASE = 0xffc800;
        static final long LIFETIME = 32_000_000;
        static final int AVAILABLE = 1, VISIBLE = 2, TUNABLE = 4;
        private record Observation(int utc, int fine, int rounded, boolean visible) {}
        private static final Observation BELOW = new Observation(1795041900, 437809937, 437812500, false);
        private static final Observation APPROACH = new Observation(1795042251, 437809422, 437812500, true);
        private static final Observation PEAK = new Observation(1795042500, 437799353, 437800000, true);
        private static final Observation RECEDE = new Observation(1795042747, 437790227, 437787500, true);
        private int generation, reason;
        private long expires;
        private Observation current;
        private boolean retireAfterTargetRead, withdrawn;
        private boolean holdExpiry;
        private final long[] guestReads = new long[8];

        boolean contains(long address, int size) {
            return size == 4 && address >= BASE && address < BASE + 32 && (address & 3) == 0;
        }

        private void publish(Observation observation, int invalidReason, long steps) {
            if (++generation == 0) generation++;
            current = observation;
            withdrawn = false;
            reason = invalidReason;
            expires = steps + LIFETIME;
        }

        private void expire(long steps) {
            if (!holdExpiry && current != null && steps >= expires) publish(null, 4, steps);
        }

        private int flags() { return current == null ? 0 : AVAILABLE | (current.visible() ? VISIBLE | TUNABLE : 0); }

        int read(long address, long steps) {
            expire(steps);
            return switch ((int) (address - BASE)) {
                case 0 -> withdrawn ? 0 : generation;
                case 4 -> flags();
                case 8 -> current == null ? 0 : current.utc();
                case 12 -> current == null ? 0 : 437_800_000;
                case 16 -> current == null ? 0 : current.fine();
                case 20 -> current == null ? 0 : current.rounded();
                case 24 -> reason;
                default -> 0;
            };
        }

        int readGuest(long address, long steps) {
            guestReads[(int) ((address - BASE) / 4)]++;
            int value = read(address, steps);
            if (retireAfterTargetRead && address == BASE + 20) {
                retireAfterTargetRead = false;
                publish(null, 1, steps);
            }
            return value;
        }

        String command(String[] fields, long steps) {
            if (fields[1].equals("expiry") && fields.length == 4) {
                if (!fields[3].equals("hold") && !fields[3].equals("release")) return "invalid";
                holdExpiry = fields[3].equals("hold");
                return "ok";
            }
            if (fields[1].equals("reads") && fields.length == 3) {
                return Arrays.toString(guestReads);
            }
            if (fields[1].equals("withdraw") && fields.length == 3) {
                current = null;
                reason = 0;
                retireAfterTargetRead = false;
                withdrawn = true;
                return "ok";
            }
            if (fields[1].equals("torn") && fields.length == 3) {
                publish(APPROACH, 0, steps);
                retireAfterTargetRead = true;
                return Integer.toUnsignedString(generation);
            }
            if (fields[1].equals("status") && fields.length == 3) {
                expire(steps);
                return String.format("%s %d %d %d %d %d %d", Integer.toUnsignedString(read(BASE, steps)), flags(),
                    read(BASE + 8, steps), read(BASE + 12, steps), read(BASE + 16, steps), read(BASE + 20, steps), reason);
            }
            if (!fields[1].equals("event") || fields.length != 4) return "invalid";
            retireAfterTargetRead = false;
            switch (fields[3]) {
                case "below" -> publish(BELOW, 0, steps);
                case "approach" -> publish(APPROACH, 0, steps);
                case "peak" -> publish(PEAK, 0, steps);
                case "recede" -> publish(RECEDE, 0, steps);
                case "missing-utc" -> publish(null, 1, steps);
                case "invalid-fix" -> publish(null, 2, steps);
                case "stale-elements" -> publish(null, 3, steps);
                default -> { return "invalid"; }
            }
            return Integer.toUnsignedString(generation);
        }
    }

    static final class XombeBootProbe {
        private record Points(long entry, long call, long returned, long checksum,
                              String pcmRegister, long fecCall, long fecReturn, boolean fixedTransforms) {}

        private static final class Routine {
            private final String name;
            private final long entry;
            private long returned = -1;
            private long start;
            private long instructions;

            Routine(String name, long entry) {
                this.name = name;
                this.entry = entry;
            }

            void sample(Cpu main, long pc, long stack) {
                if (pc == returned) {
                    instructions += main.steps - start;
                    returned = -1;
                }
                if (pc == entry) {
                    if (returned != -1) throw new IllegalStateException("Nested xombe profiling routine");
                    returned = main.chip.normalize(main.bus.readWord(stack, 4));
                    start = main.steps;
                }
            }
        }

        private final Points points;
        private final long transformForward;
        private final long transformInverse;
        private final Routine[] synthesis;
        private final ByteArrayOutputStream pcm = new ByteArrayOutputStream(44 * 320);
        private final StringBuilder report = new StringBuilder(
            "frame,decoder_instructions,fec_instructions,transform_instructions");
        private boolean active;
        private boolean finished;
        private int frames;
        private int fecCalls;
        private long decoderStart = -1;
        private long fecStart = -1;
        private long fecInstructions;
        private int forwardCalls;
        private int inverseCalls;
        private long transformReturn = -1;
        private long transformStart;
        private long transformInstructions;
        private long output;
        private long minimumStack = Long.MAX_VALUE;
        private long checksum;

        XombeBootProbe(String digest) {
            boolean consolidated = digest.equals("e3134fffbb5c79aed03190f706c1eeb3449ac47b4f6a85e775aa8654bdf90b5c");
            boolean pairedTrig = digest.equals("2bdf4c95ebdc7399c2e6d9a9bc50da82a3c3562360a9c608d2ccb10a47d0eadd");
            boolean combinedFixed = digest.equals("2477902998497e3f9cc728c3a297c3300e6ace4d6595b661d47e283e7a53a5e7");
            if (combinedFixed) {
                transformForward = 0x18224;
                transformInverse = 0x18388;
                synthesis = new Routine[]{new Routine("unvoiced", 0x1506e), new Routine("epoch", 0x16eae),
                    new Routine("voiced", 0x170ea), new Routine("fft", 0x17f50), new Routine("grain", 0x14e3c),
                    new Routine("fade", 0x14cb0), new Routine("interpolation", 0x17e5e),
                    new Routine("exp2", 0x190d8), new Routine("log2", 0x192b2)};
            } else if (pairedTrig) {
                transformForward = 0x1800c;
                transformInverse = 0x18170;
                synthesis = new Routine[]{new Routine("unvoiced", 0x150b2), new Routine("epoch", 0x16f0a),
                    new Routine("voiced", 0x170a8), new Routine("fft", 0x17d38), new Routine("wavetable", 0x14cee),
                    new Routine("grain", 0x14e08), new Routine("trig_pair", 0x19242)};
            } else if (consolidated) {
                transformForward = 0x18042;
                transformInverse = 0x181a6;
                synthesis = new Routine[]{new Routine("unvoiced", 0x150e8), new Routine("epoch", 0x16f40),
                    new Routine("voiced", 0x170de), new Routine("fft", 0x17d6e)};
            } else {
                transformForward = 0x17f9a;
                transformInverse = 0x180fe;
                synthesis = new Routine[0];
            }
            for (Routine routine : synthesis) report.append(',').append(routine.name);
            report.append('\n');
            points = switch (digest) {
                case "1f4b459d9fa348af9c3d13624b36f140bc32febf0592de4260173f8447cc1e6a",
                     "2408355d3984e2400e1e3c0b381148c633e9db14e70a3b06773f1be41342c891" ->
                    new Points(0x13b8e, 0x13c16, 0x13c1a, 0x13c90, "er3", -1, -1, false);
                case "3339918e54c1882b8f5c5579eec65c2cb1b6bbaaed48ecfb6f98b83d46031543",
                     "e3134fffbb5c79aed03190f706c1eeb3449ac47b4f6a85e775aa8654bdf90b5c",
                     "2bdf4c95ebdc7399c2e6d9a9bc50da82a3c3562360a9c608d2ccb10a47d0eadd",
                     "2477902998497e3f9cc728c3a297c3300e6ace4d6595b661d47e283e7a53a5e7" ->
                    new Points(0x13b8e, 0x13c16, 0x13c1a, 0x13c90, "er3", -1, -1, true);
                case "4b9c900f314c01379edb6c4d3ff2c78e0d6f890e2671fd215f03c5208d9946f0" ->
                    new Points(0x14008, 0x14166, 0x1416a, 0x141ec, "er5", 0x140f0, 0x140f4, false);
                case "c5e23348c3b319689a31767e81cdfb4850b1a73e27bd1a2702144295eb3e91e0" ->
                    new Points(0x14002, 0x14160, 0x14164, 0x141e6, "er5", 0x140ea, 0x140ee, false);
                default -> throw new IllegalArgumentException("Unrecognized MAIN image for the xombe boot probe");
            };
        }

        void instruction(Cpu main, long pc) {
            if (finished) return;
            if (pc == points.entry()) active = true;
            if (!active) return;
            long stack = main.chip.normalize(main.reg("er7"));
            minimumStack = Math.min(minimumStack, stack);
            for (Routine routine : synthesis) routine.sample(main, pc, stack);
            if (points.fixedTransforms()) {
                if (pc == transformReturn) {
                    transformInstructions += main.steps - transformStart;
                    transformReturn = -1;
                }
                if (pc == transformForward || pc == transformInverse) {
                    if (transformReturn != -1) throw new IllegalStateException("Nested xombe transform in boot probe");
                    if (pc == transformForward) forwardCalls++;
                    else inverseCalls++;
                    transformReturn = main.chip.normalize(main.bus.readWord(stack, 4));
                    transformStart = main.steps;
                }
            }
            if (pc == points.fecCall()) {
                fecStart = main.steps;
            } else if (pc == points.fecReturn() && fecStart >= 0) {
                fecInstructions = main.steps - fecStart;
                fecCalls++;
                fecStart = -1;
            } else if (pc == points.call()) {
                decoderStart = main.steps;
                output = main.chip.normalize(main.reg(points.pcmRegister()));
                if (!main.chip.ram(output) || !main.chip.ram(output + 319)) {
                    throw new IllegalStateException("Xombe PCM output is outside MAIN RAM");
                }
            } else if (pc == points.returned() && decoderStart >= 0) {
                for (int index = 0; index < 320; index++) pcm.write((int) main.bus.readWord(output + index, 1));
                report.append(frames++).append(',').append(main.steps - decoderStart).append(',')
                    .append(fecInstructions).append(',').append(transformInstructions);
                for (Routine routine : synthesis) {
                    if (routine.returned != -1) throw new IllegalStateException("Unfinished xombe profiling routine");
                    report.append(',').append(routine.instructions);
                    routine.instructions = 0;
                }
                report.append('\n');
                decoderStart = -1;
                fecInstructions = 0;
                transformInstructions = 0;
            } else if (pc == points.checksum()) {
                checksum = main.reg("er0") & 0xffffffffL;
                finished = true;
            }
        }

        void save(Path trace) throws IOException {
            Files.write(trace.resolveSibling("xombe-main.s16be"), pcm.toByteArray());
            Files.writeString(trace.resolveSibling("xombe-main.csv"), report.toString());
            Files.writeString(trace.resolveSibling("xombe-main-summary.txt"),
                String.format("finished=%b frames=%d fec_calls=%d min_er7=%06x checksum=%08x forward_calls=%d inverse_calls=%d%n",
                    finished, frames, fecCalls, minimumStack, checksum, forwardCalls, inverseCalls));
        }
    }

    static final class SubPcmTrace {
        private final long halfEntry;
        private final long forwardPc;
        private final long deadlinePc;
        private final boolean markPhases = "1".equals(System.getenv("FT3DR_SIM_SUB_PCM_PHASES"));
        private final boolean traceSubStack = "1".equals(System.getenv("FT3DR_SIM_SUB_PCM_STACK"));
        private final long subBranchPc = Long.decode(System.getenv().getOrDefault("FT3DR_SIM_SUB_PCM_BRANCH_PC", "-1"));
        private final ByteArrayOutputStream raw = new ByteArrayOutputStream(232 * 320);
        private final ByteArrayOutputStream playout = new ByteArrayOutputStream(232 * 320);
        private final StringBuilder rows = new StringBuilder("event,main_steps,sub_steps,tpu4_count,receiver,index,skipped\n");
        private int receipts, blocks, plays, halves;
        private final int[] ack = new int[6];
        private int ackBytes, zeros;
        private long minimumSubStack = 0x80000, minimumSubStackPc;
        private final ArrayList<SubRoutine> routines = new ArrayList<>();
        private final BitSet routineSamples = new BitSet();
        private final StringBuilder routineRows = new StringBuilder(
            "routine,return_pc,sub_steps,receiver,sequence,half,start,end\n");
        private long routineReceiver, routineSequence, routineHalf;
        private boolean decoding;
        private final PcmReturnLoss returnLoss;

        private final class SubRoutine {
            final String name;
            final long entry;
            long returnPc = -1, start;

            SubRoutine(String name, long entry) {
                this.name = name;
                this.entry = entry;
            }

            void sample(Cpu cpu, long pc, StringBuilder report) {
                if (pc == returnPc) {
                    report.append(name).append(',').append(Long.toHexString(returnPc))
                        .append(',').append(cpu.steps - start).append(',').append(routineReceiver)
                        .append(',').append(routineSequence).append(',').append(routineHalf)
                        .append(',').append(start).append(',').append(cpu.steps).append('\n');
                    returnPc = -1;
                }
                if (pc != entry) return;
                if (returnPc >= 0) throw new IllegalStateException("Nested SUB routine " + name);
                returnPc = cpu.bus.readWord(cpu.reg("R0"), 4);
                start = cpu.steps;
            }
        }

        SubPcmTrace(String main) {
            halfEntry = switch (main) {
                case "2f47e6f51c4411049033897ad5f16988ef06c8e5fa19ec4d48c40e8314a7b40c" -> 0xffc0cdc3L;
                case "0ba5aa60ca12cf3619bac03760cdf385d2401ff441543b4f8f407632080ae5c0",
                     "2e2cd834c6714b920c8ad549e269758ed94b518c90f612d3f27b5e6c77513242" -> 0xffc0cd5aL;
                case "d36c98cdde82c299a322552a6d129da59f2298d0f72f377f4a4a2ed25c804de8" -> 0xffc0cf64L;
                case "981fe09bb729e21be077c3b9a540911250820975450d49e96361dfea4fa1e4e9" -> 0xffc0cf86L;
                case "ba258faf11421a0499cfdc209485b7619a3392f2c4db39d0aa499b115fd71b8d",
                     "72ca1bfe1a1f458bd8344297dbe18991ef0fdb5e92c357d99bce45a4755d8be0",
                     "8b02960c365039cc7f1b6f21a5f3e2d1b6e09a4956db280a066e693127b217c9",
                     "c317af47f0fb903873dba021064666e2399ca8ed423f6fc1440236357ca593e0" -> 0;
                default -> throw new IllegalArgumentException("Unknown MAIN for paired SCI PCM measurement");
            };
            forwardPc = switch (main) {
                case "d36c98cdde82c299a322552a6d129da59f2298d0f72f377f4a4a2ed25c804de8",
                     "981fe09bb729e21be077c3b9a540911250820975450d49e96361dfea4fa1e4e9" -> 0x103d4;
                case "ba258faf11421a0499cfdc209485b7619a3392f2c4db39d0aa499b115fd71b8d" -> 0x12f00;
                case "72ca1bfe1a1f458bd8344297dbe18991ef0fdb5e92c357d99bce45a4755d8be0" -> 0x12f76;
                case "8b02960c365039cc7f1b6f21a5f3e2d1b6e09a4956db280a066e693127b217c9" -> 0x12f68;
                case "c317af47f0fb903873dba021064666e2399ca8ed423f6fc1440236357ca593e0" -> 0x12fac;
                default -> 0x1024c;
            };
            deadlinePc = switch ((int) forwardPc) {
                case 0x12f68 -> 0x139e0;
                case 0x12f76 -> 0x139ee;
                default -> -1;
            };
            String loss = System.getenv().getOrDefault("FT3DR_SIM_SUB_PCM_RETURN_LOSS", "");
            returnLoss = loss.isEmpty() ? null : new PcmReturnLoss(loss);
            if (returnLoss != null && forwardPc != 0x12fac)
                throw new IllegalArgumentException("Reverse PCM loss requires the pinned recovery MAIN");
            String configured = System.getenv().getOrDefault("FT3DR_SIM_SUB_PCM_ROUTINES", "");
            if (!configured.isEmpty()) {
                for (String probe : configured.split(",")) {
                    String[] parts = probe.split("=");
                    if (parts.length != 2) throw new IllegalArgumentException("Expected name=address for SUB probe");
                    routines.add(new SubRoutine(parts[0], Long.decode(parts[1])));
                }
            }
            String samples = System.getenv().getOrDefault("FT3DR_SIM_SUB_PCM_ROUTINE_SAMPLES", "");
            if (!samples.isEmpty()) {
                for (String sample : samples.split(",")) {
                    if (!sample.matches("[AB]:[0-9]{1,3}:[01]"))
                        throw new IllegalArgumentException("Expected A:sequence:half or B:sequence:half");
                    String[] fields = sample.split(":");
                    int sequence = Integer.parseInt(fields[1]);
                    if (sequence >= 116) throw new IllegalArgumentException("SUB routine sample sequence must be 0–115");
                    routineSamples.set(routineSampleIndex(sample.charAt(0) - 'A', sequence,
                                                          Integer.parseInt(fields[2])));
                }
            }
        }

        private static int routineSampleIndex(long receiver, long sequence, long half) {
            return (int) ((receiver * 116 + sequence) * 2 + half);
        }

        private void record(Cpu main, String event, long receiver, long index, long skipped) {
            long ticks = main.bus.mainTpu4 == null ? -1 : main.bus.mainTpu4.total(main.steps);
            rows.append(event).append(',').append(main.steps).append(',').append(main.board.sub.steps)
                .append(',').append(ticks).append(',').append(receiver).append(',')
                .append(index).append(',').append(skipped).append('\n');
        }

        private static void capture(Cpu main, ByteArrayOutputStream sink, long address) {
            long from = main.chip.normalize(address);
            if (!main.chip.ram(from) || !main.chip.ram(from + 319))
                throw new IllegalStateException("Paired SCI PCM points outside MAIN RAM");
            for (int i = 0; i < 320; i++) sink.write((int) main.bus.readWord(from + i, 1));
        }

        void instruction(Cpu cpu, long pc) {
            if (cpu.chip == Chip.SUB) {
                if (pc == subBranchPc) record(cpu.board.main, "sub-branch", -1, pc, 0);
                if (traceSubStack) {
                    long stack = cpu.reg("R0");
                    if (stack > 0 && cpu.steps >= 4 && stack < minimumSubStack) {
                        minimumSubStack = stack;
                        minimumSubStackPc = pc;
                    }
                }
                if (!markPhases && pc == halfEntry) halves++;
                if (decoding)
                    for (SubRoutine routine : routines) routine.sample(cpu, pc, routineRows);
                if (markPhases && pc == 0xffc000fbL) {
                    long phase = cpu.reg("R1");
                    long half = cpu.reg("R4");
                    String event = switch ((int) phase) {
                        case 0 -> "sub_ready";
                        case 1 -> half == 0 ? "half0_in" : "half1_in";
                        case 2 -> half == 0 ? "half0_out" : "half1_out";
                        case 3 -> "pcm_ready";
                        default -> throw new IllegalStateException("Unexpected SUB PCM phase " + phase);
                    };
                    if (phase == 1) {
                        halves++;
                        routineReceiver = cpu.reg("R2");
                        routineSequence = cpu.reg("R3");
                        routineHalf = half;
                        decoding = !routines.isEmpty() && (routineSamples.isEmpty() ||
                            routineSamples.get(routineSampleIndex(routineReceiver, routineSequence, half)));
                    } else if (phase == 2) {
                        decoding = false;
                        for (SubRoutine routine : routines)
                            if (routine.returnPc >= 0) throw new IllegalStateException("Unfinished SUB routine " + routine.name);
                    }
                    record(cpu.board.main, event, cpu.reg("R2"), cpu.reg("R3"), 0);
                }
                return;
            }
            if (pc == deadlinePc)
                record(cpu, "deadline0", cpu.reg("r5"), cpu.reg("er3"), 0);
            switch ((int) pc) {
                case 0x1572 -> {
                    if (receipts++ < 500) record(cpu, "receipt", cpu.reg("r0"), cpu.reg("r1"), 0);
                }
                case 0x157e -> {
                    if (blocks++ < 500) {
                        long receiver = cpu.reg("r0"), sequence = cpu.reg("r1");
                        record(cpu, "raw", receiver, sequence, 0);
                        capture(cpu, raw, cpu.reg("er2"));
                        if (returnLoss != null) returnLoss.accept(receiver, sequence);
                    }
                }
                case 0x1582 -> {
                    if (plays++ < 500) {
                        record(cpu, "play", cpu.reg("r0"), cpu.reg("r1"), cpu.reg("er2"));
                        long stack = cpu.chip.normalize(cpu.reg("er7"));
                        capture(cpu, playout, cpu.bus.readWord(stack + 4, 4));
                    }
                }
                default -> { }
            }
        }

        String status() {
            return ",\"sub_pcm_raw\":" + blocks + ",\"sub_pcm_plays\":" + plays + ",\"sub_pcm_halves\":" + halves;
        }

        void observeSubByte(Board board, int value) {
            if (markPhases) record(board.main, "subwire", -1, value, 0);
            if (ackBytes > 0) {
                if (value != 0 && ackBytes < ack.length) {
                    ack[ackBytes++] = value;
                    return;
                }
                if (value == 0 && ackBytes == ack.length && ack[1] <= 128) {
                    int checksum = 0;
                    for (int i = 2; i < ack.length; i++) {
                        if (ack[i] > 16) {
                            checksum = -1;
                            break;
                        }
                        checksum = (checksum << 4) | (ack[i] - 1);
                    }
                    int expected = 0xffff;
                    for (int i = 0; i < 2; i++) {
                        expected ^= ack[i] << 8;
                        for (int bit = 0; bit < 8; bit++)
                            expected = ((expected << 1) ^ ((expected & 0x8000) != 0 ? 0x1021 : 0)) & 0xffff;
                    }
                    if (checksum == expected) {
                        int valueAck = ack[1] + 0x7f;
                        if (board.consolePackets != null)
                            board.consolePackets.fromSub(valueAck, board.main.steps, board.display.writes);
                        record(board.main, "lcd-ack", -1, valueAck, 0);
                    }
                }
                ackBytes = 0;
                zeros = value == 0 ? 1 : 0;
            } else if (value == 2 && zeros == 2) {
                ack[ackBytes++] = value;
                zeros = 0;
            } else {
                zeros = value == 0 ? Math.min(2, zeros + 1) : 0;
            }
        }

        void observeMainByte(Board board, int value) {
            if (markPhases && board.main.pc() == forwardPc) record(board.main, "mainwire", -1, value, 0);
        }

        void observeMainRead(Board board, int value) {
            if (markPhases) record(board.main, "mainread", -1, value, 0);
        }

        private final class PcmReturnLoss {
            private static final long SEND = 0xffc00484L;
            private static final int POSITION = 26640, LENGTH = 26644, WIRE = 26300;
            final int receiver, sequence;
            boolean suppress, successorSeen, injected;
            byte[] saved;

            PcmReturnLoss(String setting) {
                if (!setting.matches("[AB]:[0-9]{1,3}"))
                    throw new IllegalArgumentException("Expected A:sequence or B:sequence");
                receiver = setting.charAt(0) - 'A';
                sequence = Integer.parseInt(setting.substring(2));
            }

            void accept(long side, long ordinal) {
                if (side == receiver && ordinal >= sequence + 2) successorSeen = true;
            }

            boolean shouldDrop(Board board) {
                var sub = board.sub;
                if (sub.pc() != SEND) return false;
                long stack = sub.reg("R0");
                int position = (int) sub.bus.readWord(stack + POSITION, 4);
                if (position == 0) {
                    if (successorSeen && !injected && saved != null) {
                        for (byte value : saved) board.toMain.add(Byte.toUnsignedInt(value));
                        record(board.main, "return-reinjected", receiver, sequence, saved.length);
                        injected = true;
                    }
                    suppress = false;
                    int length = (int) sub.bus.readWord(stack + LENGTH, 4);
                    long start = stack + WIRE;
                    if (length < 20 || sub.bus.readWord(start, 1) != 0) return false;
                    int type = (int) sub.bus.readWord(start + 1, 1);
                    if (type != 1 && type != 3) return false;
                    byte[] header = new byte[13];
                    int cursor = 2, output = 0;
                    while (output < header.length && cursor < length - 1) {
                        int code = (int) sub.bus.readWord(start + cursor++, 1);
                        if (code < 1 || cursor + code > length) return false;
                        for (int n = 1; n < code && output < header.length; n++)
                            header[output++] = (byte) sub.bus.readWord(start + cursor++, 1);
                        if (code < 255 && output < header.length) header[output++] = 0;
                    }
                    if (output < header.length || header[0] != receiver) return false;
                    long ordinal = 0;
                    for (int i = 9; i < 13; i++) ordinal = (ordinal << 8) | Byte.toUnsignedInt(header[i]);
                    if (ordinal != sequence) return false;
                    suppress = true;
                    if (saved == null) {
                        saved = new byte[length];
                        for (int i = 0; i < length; i++) saved[i] = (byte) sub.bus.readWord(start + i, 1);
                    }
                    record(board.main, "return-dropped", receiver, sequence, length);
                }
                return suppress;
            }
        }

        void save(Path trace) throws IOException {
            Files.write(trace.resolveSibling("sub-sci-raw.s16be"), raw.toByteArray());
            Files.write(trace.resolveSibling("sub-sci-playout.s16be"), playout.toByteArray());
            Files.writeString(trace.resolveSibling("sub-sci-timing.csv"), rows.toString());
            if (traceSubStack) {
                Files.writeString(trace.resolveSibling("sub-sci-stack.txt"),
                    String.format("SUB stack minimum R0=%08x PC=%08x%n", minimumSubStack, minimumSubStackPc));
            }
            if (!routines.isEmpty())
                Files.writeString(trace.resolveSibling("sub-sci-routines.csv"), routineRows.toString());
        }
    }

    static class SatelliteReplayProbe {
        private static final long STATUS = 0x10e0;
        private static final long FRAMES = 0x1000;
        private final long workEntry = Long.decode(System.getenv().getOrDefault("FT3DR_SIM_SAT_SERVICE_ENTRY", "0"));
        private long returnPc = -1;
        private long workStart;
        private long workCalls;
        private long longestWork;
        private long lastViewByteAt;
        private long longestSearchReply;
        private long searchReplies;

        void instruction(Cpu sub, long pc) {
            if (returnPc >= 0 && pc == returnPc) {
                longestWork = Math.max(longestWork, sub.steps - workStart);
                workCalls++;
                returnPc = -1;
            }
            if (returnPc < 0 && workEntry != 0 && pc == workEntry) {
                returnPc = sub.bus.readWord(sub.reg("R0"), 4);
                workStart = sub.steps;
            }
        }

        long elapsed(Board board) {
            // MAIN and SUB run in alternating emulator slices.
            return Math.max(board.main.steps, board.sub.steps);
        }

        void viewByte(Board board) {
            lastViewByteAt = elapsed(board);
        }

        void viewReply(Board board) {
            if (board.sub.bus.readWord(STATUS, 4) == 1) {
                searchReplies++;
                longestSearchReply = Math.max(longestSearchReply, elapsed(board) - lastViewByteAt);
            }
        }

        String status(Board board) {
            var bus = board.sub.bus;
            long[] header = new long[4];
            for (int index = 0; index < header.length; index++) header[index] = bus.readWord(STATUS + index * 4L, 4);
            String data = "";
            if (header[0] == 3 && header[2] == 7) {
                byte[] frames = new byte[7 * 32];
                for (int index = 0; index < frames.length; index++) frames[index] = (byte) bus.raw(FRAMES + index);
                data = java.util.HexFormat.of().formatHex(frames);
            }
            return String.format(",\"satellite_replay\":%s,\"satellite_frames\":\"%s\",\"satellite_work_calls\":%d,"
                + "\"satellite_longest_work\":%d,\"satellite_replies_while_searching\":%d,\"satellite_longest_reply\":%d",
                Arrays.toString(header), data, workCalls, longestWork, searchReplies, longestSearchReply);
        }
    }

    static class ReceiveTonePins {
        static final int SAMPLES_LIMIT = 32_000;
        static final int STEPS_PER_SAMPLE = 4000;
        private final EnumMap<Receiver, Stimulus> signals = new EnumMap<>(Receiver.class);
        private final EnumMap<Receiver, Stimulus> stations = new EnumMap<>(Receiver.class);
        record Stimulus(byte[] levels, int frequency, long start) {}

        private boolean valid(byte[] levels) {
            if (levels.length == 0 || levels.length > SAMPLES_LIMIT) return false;
            for (byte level : levels) if (level != 0 && level != 1) return false;
            return true;
        }

        long load(Board board, Receiver receiver, byte[] levels) {
            if (!ready(board, receiver) || !valid(levels)) return -1;
            long start = board.main.steps;
            signals.put(receiver, new Stimulus(levels, board.frequency(receiver), start));
            return start;
        }

        long station(Board board, Receiver receiver, int frequency, byte[] levels) {
            if (frequency <= 0 || !valid(levels)) return -1;
            long start = board.main.steps;
            stations.put(receiver, new Stimulus(levels, frequency, start));
            return start;
        }

        void removeStation(Receiver receiver) {
            stations.remove(receiver);
        }

        private boolean ready(Board board, Receiver receiver) {
            return !board.main.sleeping && board.frequency(receiver) != 0
                && board.receivePll.chips[receiver.ordinal()].locked(board.main.steps)
                && board.receivedSignal(receiver) != null;
        }

        void invalidate(Receiver receiver) {
            signals.remove(receiver);
        }

        void carrierChanged(Board board, Receiver receiver) {
            if (board.receivedSignal(receiver) == null) invalidate(receiver);
        }

        int bits(Board board) {
            return sample(board, Receiver.A) << 4 | sample(board, Receiver.B) << 5;
        }

        private int sample(Board board, Receiver receiver) {
            Stimulus signal = signals.get(receiver);
            if (signal == null && stations.isEmpty()) return 0;
            if (!ready(board, receiver)) {
                invalidate(receiver);
                return 0;
            }
            int frequency = board.frequency(receiver);
            if (signal != null && signal.frequency() != frequency) {
                invalidate(receiver);
                signal = null;
            }
            if (signal == null) signal = stations.get(receiver);
            if (signal == null || signal.frequency() != frequency) return 0;
            long index = (board.main.steps - signal.start()) / STEPS_PER_SAMPLE;
            return signal.levels()[(int) (index % signal.levels().length)];
        }
    }

    static class RadioFoundryDmr {
        static final int TEXT_LIMIT = 160;
        static final int PCM_LIMIT = 360000;
        private static final long LIFETIME = 8_192_000;
        private final MethodHandle decode;
        private Event pending;
        private int nextId;
        private int acknowledged;
        private boolean guestAvailable = true;

        record Event(int id, Receiver receiver, int frequency, byte[] text, long expires) {}

        RadioFoundryDmr(String library) {
            var decodeAddress = SymbolLookup.libraryLookup(Path.of(library), Arena.global())
                .find("ft3dr_dmr_decode").orElseThrow();
            var pointer = ValueLayout.ADDRESS;
            var size = ValueLayout.JAVA_LONG;
            decode = Linker.nativeLinker().downcallHandle(decodeAddress,
                FunctionDescriptor.of(size, pointer, size, pointer, size));
        }

        void invalidate(Receiver receiver) {
            if (pending != null && pending.receiver() == receiver) pending = null;
        }

        private boolean ready(Board board, Receiver receiver) {
            var chip = board.receivePll.chips[receiver.ordinal()];
            return !board.main.sleeping && board.frequency(receiver) > 0 && chip.locked(board.main.steps)
                && chip.progress[0] == 0 && chip.progress[1] == 0;
        }

        void refresh(Board board) {
            if (pending != null && (pending.expires() <= board.main.steps
                    || !ready(board, pending.receiver()))) pending = null;
        }

        void setGuestAvailability(boolean available) {
            guestAvailable = available;
            if (!available) {
                pending = null;
                acknowledged = 0;
            }
        }

        String testText(Board board, Receiver receiver, byte[] text) {
            if (!guestAvailable) return "unavailable";
            refresh(board);
            if (pending != null) return "busy";
            if (!ready(board, receiver)) return "unlocked";
            for (byte value : text) {
                if (value < 32 || value > 126) return "invalid";
            }
            if (++nextId == 0) ++nextId;
            pending = new Event(nextId, receiver, board.frequency(receiver), text, board.main.steps + LIFETIME);
            return "accepted";
        }

        String recording(Board board, Receiver receiver, Path recording) throws IOException {
            if (!guestAvailable) return "unavailable";
            refresh(board);
            if (pending != null) return "busy";
            if (!ready(board, receiver)) return "unlocked";
            byte[] data;
            try (var file = Files.newInputStream(recording, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                data = file.readNBytes(PCM_LIMIT + 1);
            }
            if (data.length == 0 || data.length > PCM_LIMIT || (data.length & 1) != 0) return "invalid";
            try (Arena arena = Arena.ofConfined()) {
                var input = arena.allocate(data.length, Short.BYTES);
                input.copyFrom(MemorySegment.ofArray(data));
                var output = arena.allocate(TEXT_LIMIT);
                long length = (long) decode.invokeExact(input, (long) data.length / 2, output, (long) TEXT_LIMIT);
                if (length <= 0 || length > TEXT_LIMIT) return "rejected";
                if (++nextId == 0) ++nextId;
                pending = new Event(nextId, receiver, board.frequency(receiver),
                    output.asSlice(0, length).toArray(ValueLayout.JAVA_BYTE), board.main.steps + LIFETIME);
                return "accepted";
            } catch (Throwable error) {
                throw new IllegalStateException("RadioFoundry DMR decoder failed", error);
            }
        }

        void read(Board board, long address, byte[] value) {
            refresh(board);
            Arrays.fill(value, (byte) 0);
            if (!guestAvailable) {
                if (address == SIM_DMR_RX && value.length == 1) value[0] = (byte) 255;
                return;
            }
            if (value.length == 4 && address == SIM_DMR_RX_ACK) {
                ByteBuffer.wrap(value).putInt(acknowledged);
            } else if (pending != null && value.length == 4) {
                if (address == SIM_DMR_RX + 4) ByteBuffer.wrap(value).putInt(pending.frequency());
                if (address == SIM_DMR_RX + 8) ByteBuffer.wrap(value).putInt(pending.id());
            } else if (pending != null && value.length == 1) {
                if (address == SIM_DMR_RX) value[0] = 1;
                else if (address == SIM_DMR_RX + 1) value[0] = (byte) pending.receiver().ordinal();
                else if (address == SIM_DMR_RX + 2) value[0] = (byte) pending.text().length;
                else if (address >= SIM_DMR_RX_TEXT && address < SIM_DMR_RX_TEXT + pending.text().length)
                    value[0] = pending.text()[(int) (address - SIM_DMR_RX_TEXT)];
            }
        }

        void acknowledge(Board board, int id) {
            refresh(board);
            acknowledged = 0;
            if (pending != null && pending.id() == id) {
                acknowledged = id;
                pending = null;
            }
        }
    }

    static class RadioFoundryScan {
        private final MethodHandle event;
        private final MethodHandle configure;
        private final MethodHandle config;
        private final MethodHandle slots;
        Integer testClock;
        int view = 0xf0;
        long requests;
        long stops;

        RadioFoundryScan(String library) {
            var symbols = SymbolLookup.libraryLookup(Path.of(library), Arena.global());
            var linker = Linker.nativeLinker();
            var scanEvent = symbols.find("ft3dr_scan_event").orElseThrow();
            event = linker.downcallHandle(scanEvent,
                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));
            var descriptor = FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT);
            configure = symbols.find("ft3dr_scan_configure").map(addr -> linker.downcallHandle(addr, descriptor)).orElse(null);
            config = symbols.find("ft3dr_scan_config").map(addr -> linker.downcallHandle(addr, descriptor)).orElse(null);
            slots = symbols.find("ft3dr_scan_slots").map(addr -> linker.downcallHandle(addr, descriptor)).orElse(null);
            view = 0;
        }

        void setConfig(int packed) {
            if (configure == null || config == null) return;
            try {
                int accepted = (int) configure.invokeExact(packed);
                if (accepted < 0) throw new IllegalStateException("RadioFoundry scan config rejected unexpectedly");
            } catch (Throwable error) {
                throw new IllegalStateException("RadioFoundry scan settings failed", error);
            }
        }

        int readConfig(int active) {
            if (config == null || configure == null) return -1;
            try {
                return (int) config.invokeExact(active);
            } catch (Throwable error) {
                throw new IllegalStateException("RadioFoundry scan readback failed", error);
            }
        }

        int selectSlots(int mask) {
            if (slots == null) return -1;
            try {
                return (int) slots.invokeExact(mask);
            } catch (Throwable error) {
                throw new IllegalStateException("RadioFoundry scan slots failed", error);
            }
        }

        void update(int request, long steps) {
            try {
                int clock = testClock == null ? (int) (steps / 8192) : testClock;
                view = (int) event.invokeExact(request, clock);
                requests++;
                if ((request >>> 24) == 4) stops++;
            } catch (Throwable error) {
                throw new IllegalStateException("RadioFoundry scan backend failed", error);
            }
        }
    }

    static class ReceiveKissPeer {
        private final MethodHandle encode;
        private final ArrayDeque<Notification> pending = new ArrayDeque<>();
        private int state;
        private long generation;

        record Notification(Receiver receiver, int frequency, byte[] wire, long expires) {}

        ReceiveKissPeer(SymbolLookup symbols) {
            var address = ValueLayout.ADDRESS;
            var size = ValueLayout.JAVA_LONG;
            encode = Linker.nativeLinker().downcallHandle(symbols.find("kiss_encode").orElseThrow(),
                FunctionDescriptor.of(size, ValueLayout.JAVA_BYTE, address, size, address, size));
        }

        int state() { return state; }

        void connect() {
            if (state == 0) state = 1;
        }

        void subscribe() {
            if (state == 1) {
                state = 2;
                generation++;
            }
        }

        void disconnect() {
            state = 0;
            pending.clear();
        }

        long subscriber() { return state == 2 ? generation : 0; }

        void gap(Receiver receiver) {
            pending.removeIf(notification -> notification.receiver() == receiver);
        }

        void expire(long steps) {
            pending.removeIf(notification -> notification.expires() <= steps);
        }

        void offer(long subscriber, Receiver receiver, int frequency, MemorySegment frame, long size, long expires) {
            if (subscriber == 0 || subscriber != subscriber() || pending.size() >= 4) return;
            try (Arena storage = Arena.ofConfined()) {
                var output = storage.allocate(2 * size + 4);
                long length = (long) encode.invokeExact((byte) 0, frame, size, output, output.byteSize());
                if (length > 0) pending.add(new Notification(receiver, frequency,
                    output.asSlice(0, length).toArray(ValueLayout.JAVA_BYTE), expires));
            } catch (Throwable error) {
                throw new IllegalStateException("RadioFoundry KISS encoding failed", error);
            }
        }

        String take() {
            Notification next = pending.poll();
            return next == null ? "empty" : next.receiver() + " " + next.frequency() + " "
                + java.util.HexFormat.of().formatHex(next.wire());
        }
    }

    static class KissApplicationIngress {
        static final long BASE = 0xffc8c0;
        private static final int STREAM_LIMIT = 512, FRAME_LIMIT = 384, RESULT_LIMIT = 4;
        private final boolean guardedPop = !"0".equals(System.getenv("FT3DR_SIM_BLE_KISS_GUARDED_POP"));
        private final ArrayDeque<Integer> stream = new ArrayDeque<>();
        private record Result(int status, byte[] frame) {}
        private final ArrayDeque<Result> results = new ArrayDeque<>();
        private final ByteArrayOutputStream staging = new ByteArrayOutputStream();
        private int generation, expectedPopGeneration, resultStatus = -1, publication;
        private boolean stagingActive, stagingOverflow;
        private long stageWrites, statusWrites, appendWrites, publishWrites, retiredPublishWrites;

        boolean contains(long address) {
            return address >= BASE && address < BASE + 44;
        }

        void synchronize(long subscriber) {
            if ((int) subscriber == generation) return;
            generation = (int) subscriber;
            expectedPopGeneration = 0;
            stream.clear();
            results.clear();
            resetStage(false);
        }

        private void resetStage(boolean active) {
            stagingActive = active;
            stagingOverflow = false;
            resultStatus = -1;
            staging.reset();
            publication = 0;
        }

        long read(long address, int size) {
            if (size != 4) return 0;
            return switch ((int) (address - BASE)) {
                case 0 -> 1;
                case 4 -> Integer.toUnsignedLong(generation);
                case 8 -> stream.size();
                case 12 -> stream.isEmpty() ? 256 : stream.removeFirst();
                case 28 -> publication;
                case 32 -> results.size();
                case 36 -> guardedPop ? 1 : 0;
                case 40 -> {
                    boolean current = expectedPopGeneration != 0 && expectedPopGeneration == generation;
                    expectedPopGeneration = 0;
                    yield current && !stream.isEmpty() ? stream.removeFirst() : 256;
                }
                default -> 0;
            };
        }

        void write(long address, int size, long value) {
            if (size != 4) return;
            int offset = (int) (address - BASE);
            switch (offset) {
                case 16 -> stageWrites++;
                case 20 -> statusWrites++;
                case 24 -> appendWrites++;
                case 28 -> {
                    publishWrites++;
                    if ((int) value != generation) retiredPublishWrites++;
                }
            }
            if (offset == 36) {
                expectedPopGeneration = guardedPop && (int) value == generation ? (int) value : 0;
                return;
            }
            if (generation == 0) return;
            if (offset == 16) {
                if ((int) value == generation) resetStage(true);
                return;
            }
            if (!stagingActive) return;
            switch (offset) {
                case 20 -> resultStatus = value <= 1 ? (int) value : -1;
                case 24 -> {
                    if (value > 255 || staging.size() >= FRAME_LIMIT) stagingOverflow = true;
                    else staging.write((int) value);
                }
                case 28 -> {
                    if ((int) value != generation) return;
                    if (stagingOverflow || resultStatus < 0 || (resultStatus == 0 && staging.size() == 0)) {
                        resetStage(false);
                        publication = 3;
                    } else if (results.size() == RESULT_LIMIT) {
                        publication = 2;
                    } else {
                        results.addLast(new Result(resultStatus, staging.toByteArray()));
                        resetStage(false);
                        publication = 1;
                    }
                }
                default -> { }
            }
        }

        String resultWrites() {
            return stageWrites + " " + statusWrites + " " + appendWrites + " " + publishWrites + " " + retiredPublishWrites;
        }

        String command(String[] fields) {
            if (fields.length < 3) return "invalid";
            if (fields[1].equals("status") && fields.length == 3) {
                return Integer.toUnsignedString(generation) + " " + stream.size() + " " + results.size();
            }
            if (fields.length < 4) return "invalid";
            if (generation == 0 || Integer.parseUnsignedInt(fields[3]) != generation) return "stale";
            if (fields[1].equals("take") && fields.length == 4) {
                Result result = results.pollFirst();
                if (result == null) return "empty";
                String bytes = java.util.HexFormat.of().formatHex(result.frame());
                return Integer.toUnsignedString(generation) + " " + (result.status() == 0 ? "accepted" : "refused")
                    + " " + (bytes.isEmpty() ? "-" : bytes);
            }
            if (!fields[1].equals("write") || fields.length != 5 || fields[4].length() < 2
                    || fields[4].length() > 2 * STREAM_LIMIT) return "invalid";
            byte[] bytes = java.util.HexFormat.of().parseHex(fields[4]);
            if (bytes.length > STREAM_LIMIT - stream.size()) return "busy";
            for (byte value : bytes) stream.addLast(Byte.toUnsignedInt(value));
            return "queued";
        }
    }

    static class PhoneChannelWrite {
        static final long BASE = 0xffc840;
        static final int RECORD_BYTES = 16;
        static final int QUEUED = 1, CLAIMED = 2, PENDING = 3;
        private record Request(int identity, int link, int generation, int slot, byte[] record) {}
        private record Reply(int identity, int status, int generation) {}
        private final ArrayDeque<Reply> replies = new ArrayDeque<>(2);
        private Request current;
        private boolean dropDuringCopy;
        private int sequence, phase, responseStatus = -1, responseGeneration;

        boolean contains(long address) { return address >= BASE && address < BASE + 52; }

        String stage(int activeLink, int link, int generation, int slot, byte[] record) {
            if (activeLink == 0 || link != activeLink) return "stale";
            if (slot < 1 || slot > 80 || record.length != RECORD_BYTES) return "invalid";
            if (phase != 0 || !replies.isEmpty()) return "busy";
            if (++sequence == 0) ++sequence;
            current = new Request(sequence, link, generation, slot, record.clone());
            phase = QUEUED;
            return Integer.toUnsignedString(sequence);
        }

        String take(int activeLink, int link) {
            if (activeLink == 0 || link != activeLink) return "stale";
            Reply reply = replies.pollFirst();
            return reply == null ? "empty" : String.format("%s %d %s", Integer.toUnsignedString(reply.identity()),
                reply.status(), Integer.toUnsignedString(reply.generation()));
        }

        private void clearStaging() {
            current = null;
            dropDuringCopy = false;
            phase = 0;
            responseStatus = -1;
            responseGeneration = 0;
        }

        void disconnect() {
            clearStaging();
            replies.clear();
        }

        boolean dropLinkAfterRead(long address, int size) {
            return dropDuringCopy && phase == QUEUED && size == 1 && address == BASE + 39;
        }

        long read(long address, int size) {
            int offset = (int) (address - BASE);
            if (current == null) return 0;
            if (size == 1 && offset >= 32 && offset < 48) return Byte.toUnsignedInt(current.record()[offset - 32]);
            if (size != 4) return 0;
            return switch (offset) {
                case 0 -> phase;
                case 4 -> Integer.toUnsignedLong(current.link());
                case 8 -> Integer.toUnsignedLong(current.identity());
                case 12 -> Integer.toUnsignedLong(current.generation());
                case 16 -> current.slot();
                default -> 0;
            };
        }

        void write(long address, int size, long value, int activeLink) {
            if (size != 4 || current == null || activeLink != current.link()) return;
            int offset = (int) (address - BASE);
            if (offset == 48 && phase == QUEUED && (int) value == current.identity()) {
                phase = CLAIMED;
                return;
            }
            if (phase != CLAIMED && phase != PENDING) return;
            switch (offset) {
                case 20 -> responseStatus = value <= 2 ? (int) value : -1;
                case 24 -> responseGeneration = (int) value;
                case 28 -> {
                    if ((int) value != current.identity() || responseStatus < 0) return;
                    if (responseStatus == 1 && phase != CLAIMED) return;
                    replies.add(new Reply(current.identity(), responseStatus, responseGeneration));
                    if (responseStatus == 1) {
                        phase = PENDING;
                        responseStatus = -1;
                    } else clearStaging();
                }
                default -> { }
            }
        }

        String command(String[] fields, int activeLink) {
            if (fields[1].equals("take") && fields.length == 4)
                return take(activeLink, Integer.parseUnsignedInt(fields[3]));
            if (fields[1].matches("stage|torn") && fields.length == 7 && fields[6].matches("[0-9a-fA-F]{32}")) {
                String response = stage(activeLink, Integer.parseUnsignedInt(fields[3]), Integer.parseUnsignedInt(fields[4]),
                    Integer.parseInt(fields[5]), java.util.HexFormat.of().parseHex(fields[6]));
                if (fields[1].equals("torn") && phase == QUEUED && response.equals(Integer.toUnsignedString(sequence)))
                    dropDuringCopy = true;
                return response;
            }
            return "invalid";
        }
    }

    static class PhoneLiveTune {
        static final long BASE = 0xffc880;
        private static final int QUEUED = 1, CLAIMED = 2;

        private record Request(int ticket, int link, int id, int receiver, int frequency) {}
        private record Reply(int id, int receiver, int status, int frequency) {}

        private Request request;
        private Reply reply;
        private boolean retireOnClaim;
        private int sequence, phase, status = -1, resultingFrequency;

        boolean contains(long address) { return address >= BASE && address < BASE + 36; }

        void disconnect() {
            clearRequest();
            reply = null;
        }

        private void clearRequest() {
            request = null;
            retireOnClaim = false;
            phase = 0;
            status = -1;
            resultingFrequency = 0;
        }

        private boolean ownsRequest(int link) { return request != null && link != 0 && request.link() == link; }

        long read(long address, int size, int link) {
            if (size != 4) return 0;
            int offset = (int) (address - BASE);
            if (offset == 0) return 1;
            if (!ownsRequest(link)) return 0;
            return switch (offset) {
                case 4 -> phase;
                case 8 -> Integer.toUnsignedLong(request.link());
                case 12 -> Integer.toUnsignedLong(request.ticket());
                case 16 -> Integer.toUnsignedLong(request.id());
                case 20 -> request.receiver();
                case 24 -> Integer.toUnsignedLong(request.frequency());
                default -> 0;
            };
        }

        boolean write(long address, int size, long value, int link) {
            if (size != 4 || !ownsRequest(link)) return false;
            int offset = (int) (address - BASE);
            if (offset == 28 && phase == QUEUED && (int) value == request.ticket()) {
                phase = CLAIMED;
                return retireOnClaim;
            }
            if (phase != CLAIMED) return false;
            switch (offset) {
                case 20 -> status = value <= 1 ? (int) value : -1;
                case 24 -> resultingFrequency = (int) value;
                case 32 -> {
                    if ((int) value != request.ticket() || status < 0 || resultingFrequency == 0) return false;
                    reply = new Reply(request.id(), request.receiver(), status, resultingFrequency);
                    clearRequest();
                }
                default -> { }
            }
            return false;
        }

        String command(String[] fields, int activeLink) {
            if (fields.length != 4 && fields.length != 7) return "invalid";
            int link = Integer.parseUnsignedInt(fields[3]);
            if (activeLink == 0 || activeLink != link) return "stale";
            if (fields[1].equals("take") && fields.length == 4) {
                if (reply == null) return "empty";
                String result = Integer.toUnsignedString(reply.id()) + " " + Receiver.values()[reply.receiver()]
                    + " " + (reply.status() == 0 ? "accepted" : "refused") + " "
                    + Integer.toUnsignedString(reply.frequency());
                reply = null;
                return result;
            }
            boolean injectRetirement = fields[1].equals("stage-retire-claim");
            if ((!fields[1].equals("stage") && !injectRetirement) || fields.length != 7) return "invalid";
            int id = Integer.parseUnsignedInt(fields[4]);
            int receiver = Receiver.valueOf(fields[5]).ordinal();
            int frequency = Integer.parseUnsignedInt(fields[6]);
            if (id == 0 || frequency == 0) return "invalid";
            if (request != null || reply != null) return "busy";
            if (++sequence == 0) ++sequence;
            request = new Request(sequence, link, id, receiver, frequency);
            phase = QUEUED;
            retireOnClaim = injectRetirement;
            return "queued";
        }
    }

    static class GuestBluetoothSessions {
        static final int RESPONSE_LIMIT = 32;
        private final boolean expandedMemory;
        private final boolean fullReadEnabled;
        private final Endpoint phone = new Endpoint();
        private final Endpoint headset = new Endpoint();
        private final byte[] response = new byte[RESPONSE_LIMIT];
        private byte[] pendingResponse;
        private int request;
        private int sequence;
        private int slot;
        private int memoryCount = 3;
        private int length;
        private int accepted;
        private boolean phoneRecovering;
        private boolean legacyReportsCapacity;
        private final ArrayList<int[]> capacityWrites = new ArrayList<>();

        GuestBluetoothSessions(boolean expandedMemory, boolean fullReadEnabled) {
            this.expandedMemory = expandedMemory;
            this.fullReadEnabled = fullReadEnabled;
        }

        private static class Endpoint {
            int state;
            int generation;
            int event;
        }

        final PhoneChannelWrite channelWrite = "1".equals(System.getenv("FT3DR_SIM_BT_CHANNEL_WRITE"))
            ? new PhoneChannelWrite() : null;
        final PhoneLiveTune liveTune = "1".equals(System.getenv("FT3DR_SIM_BT_LIVE_TUNE"))
            ? new PhoneLiveTune() : null;

        int subscribedPhone() { return phone.state == 3 ? phone.generation : 0; }

        private Endpoint endpoint(boolean audio) {
            return audio ? headset : phone;
        }

        private boolean available(Board board, boolean audio) {
            return audio ? board.rxAccessory != null
                : !phoneRecovering && board.foundryPacket != null && board.foundryPacket.kiss != null;
        }

        boolean resetPhone(Board board) {
            if (!available(board, false)) return false;
            disconnect(board, false);
            phone.state = 0;
            phone.event = 4;
            memoryCount = 3;
            phoneRecovering = true;
            return true;
        }

        boolean restorePhone() {
            if (!phoneRecovering) return false;
            phoneRecovering = false;
            return true;
        }

        private void disconnect(Board board, boolean audio) {
            if (audio) {
                board.rxAccessory.disconnect();
                if (board.simulatedPtt != null) board.simulatedPtt.headsetLink(0, board.main.steps);
            } else {
                board.foundryPacket.phoneKiss.disconnect();
                clearTransaction();
                if (channelWrite != null) channelWrite.disconnect();
                if (liveTune != null) liveTune.disconnect();
            }
        }

        private void clearTransaction() {
            request = 0;
            slot = 0;
            accepted = 0;
            length = 0;
            pendingResponse = null;
            Arrays.fill(response, (byte) 0);
        }

        void command(Board board, boolean audio, int action) {
            if (!available(board, audio)) return;
            Endpoint endpoint = endpoint(audio);
            if (action == 1 && (endpoint.state == 0 || endpoint.state == 4)) {
                if (++endpoint.generation == 0) ++endpoint.generation;
                endpoint.state = 1;
                endpoint.event = 0;
            } else if ((action == 2 && endpoint.state == 1)
                    || (action == 3 && (endpoint.state == 2 || endpoint.state == 3))) {
                disconnect(board, audio);
                endpoint.event = action == 2 ? 3 : 4;
                endpoint.state = 0;
            }
        }

        String peer(Board board, boolean audio, int generation, String action) {
            Endpoint endpoint = endpoint(audio);
            if (!available(board, audio) || generation == 0 || generation != endpoint.generation) return "stale";
            switch (action) {
                case "complete" -> {
                    if (endpoint.state != 1) return "stale";
                    if (audio) {
                        board.rxAccessory.connect();
                        if (board.simulatedPtt != null) board.simulatedPtt.headsetLink(generation, board.main.steps);
                    } else board.foundryPacket.phoneKiss.connect();
                    endpoint.state = 2;
                    endpoint.event = 1;
                }
                case "fail" -> {
                    if (endpoint.state != 1) return "stale";
                    endpoint.state = 4;
                    endpoint.event = 2;
                }
                case "subscribe" -> {
                    if (audio || endpoint.state != 2) return "stale";
                    board.foundryPacket.phoneKiss.subscribe();
                    endpoint.state = 3;
                }
                case "lost" -> {
                    if (endpoint.state != 2 && endpoint.state != 3) return "stale";
                    disconnect(board, audio);
                    endpoint.state = 0;
                    endpoint.event = 4;
                }
                default -> { return "invalid"; }
            }
            return "ok";
        }

        int reconnectHeadset(Board board, int retired) {
            if (!peer(board, true, retired, "lost").equals("ok")) return 0;
            command(board, true, 1);
            int next = headset.generation;
            return peer(board, true, next, "complete").equals("ok") ? next : 0;
        }

        String request(int generation, int selectedSlot) {
            if (phone.state != 3 || generation != phone.generation) return "stale";
            if (selectedSlot < 1 || selectedSlot > memoryCount) return "invalid";
            if (request != 0 || pendingResponse != null) return "busy";
            if (++sequence == 0) ++sequence;
            request = sequence;
            slot = selectedSlot;
            accepted = 0;
            length = 0;
            Arrays.fill(response, (byte) 0);
            return Integer.toUnsignedString(sequence);
        }

        String take(int generation) {
            if (phone.state != 3 || generation != phone.generation) return "stale";
            if (pendingResponse == null) return "empty";
            String result = Integer.toUnsignedString(accepted) + " " + java.util.HexFormat.of().formatHex(pendingResponse);
            pendingResponse = null;
            return result;
        }

        void read(Board board, long address, byte[] output) {
            Arrays.fill(output, (byte) 0);
            int offset = (int) (address - SIM_BT_SESSION);
            if (output.length == 1) {
                output[0] = (byte) switch (offset) {
                    case 0 -> available(board, false) ? phone.state : 255;
                    case 1 -> available(board, true) ? headset.state : 255;
                    case 12 -> phone.event;
                    case 13 -> headset.event;
                    case 14 -> (expandedMemory || legacyReportsCapacity) && available(board, false) ? memoryCount : 0;
                    case 16 -> request == 0 ? 0 : 1;
                    case 17 -> slot;
                    default -> 0;
                };
            } else if (output.length == 4) {
                int value = switch (offset) {
                    case 4 -> phone.generation;
                    case 8 -> headset.generation;
                    case 20 -> request;
                    case 24 -> accepted;
                    default -> 0;
                };
                ByteBuffer.wrap(output).putInt(value);
            }
        }

        void write(Board board, long address, byte[] value, long scalar) {
            int offset = (int) (address - SIM_BT_SESSION);
            if (value.length == 1 && (offset == 2 || offset == 3)) {
                command(board, offset == 3, Byte.toUnsignedInt(value[0]));
                return;
            }
            if (value.length == 1 && offset == 14) {
                int count = Byte.toUnsignedInt(value[0]);
                if (expandedMemory && available(board, false) && (phone.state == 0 || phone.state == 4)
                        && (count == 3 || count == 12 || (fullReadEnabled && count == 80))) memoryCount = count;
                if (board.bootProbe && capacityWrites.size() < 32) capacityWrites.add(new int[]{count, memoryCount});
                return;
            }
            if (request == 0 || phone.state != 3) return;
            if (value.length == 1 && offset == 28) {
                length = Byte.toUnsignedInt(value[0]);
            } else if (value.length == 1 && address >= SIM_BT_RESPONSE
                    && address < SIM_BT_RESPONSE + RESPONSE_LIMIT) {
                response[(int) (address - SIM_BT_RESPONSE)] = value[0];
            } else if (value.length == 4 && offset == 24 && (int) scalar == request
                    && length > 0 && length <= RESPONSE_LIMIT) {
                pendingResponse = Arrays.copyOf(response, length);
                accepted = request;
                request = 0;
                slot = 0;
            }
        }
    }

    static class WiredPacketQueue {
        static final long BASE = 0xffc500;
        static final long DATA = BASE + 32;
        static final int LIMIT = 512;
        private final ArrayDeque<Frame> queue = new ArrayDeque<>();
        private int epoch;
        private int nextId;
        private boolean active;
        private boolean retireOnSixteenthByte;
        private int injectedRetirements;
        private int staleAcknowledgements;
        record Frame(int id, Receiver receiver, int frequency, int capture, byte[] bytes, long expires) {}

        int epoch() { return active ? epoch : 0; }

        boolean enable(boolean enabled) {
            if (active == enabled) return false;
            active = enabled;
            retire();
            return true;
        }

        void retire() {
            if (++epoch == 0) epoch++;
            queue.clear();
        }

        void offer(int observedEpoch, Receiver receiver, int frequency, int capture,
                   MemorySegment payload, long length, long expires) {
            if (!active || observedEpoch != epoch || length < 1 || length > LIMIT || queue.size() >= 4) return;
            if (++nextId == 0) nextId++;
            queue.add(new Frame(nextId, receiver, frequency, capture,
                payload.asSlice(0, length).toArray(ValueLayout.JAVA_BYTE), expires));
        }

        void gap(Receiver receiver) { queue.removeIf(frame -> frame.receiver() == receiver); }
        void expire(long steps) { queue.removeIf(frame -> frame.expires() <= steps); }
        void ack(int id) {
            Frame frame = queue.peek();
            if (frame != null && frame.id() == id) queue.remove();
            else staleAcknowledgements++;
        }

        boolean contains(long address) { return address >= BASE && address < DATA + LIMIT; }

        long read(long address, int size) {
            Frame frame = queue.peek();
            if (address >= DATA && size == 1) {
                int offset = (int) (address - DATA);
                if (frame != null && offset == 15 && offset < frame.bytes().length && retireOnSixteenthByte) {
                    retireOnSixteenthByte = false;
                    injectedRetirements++;
                    queue.remove();
                }
                return frame != null && offset < frame.bytes().length ? Byte.toUnsignedInt(frame.bytes()[offset]) : 0;
            }
            if (size != 4) return 0;
            if (address == BASE + 20) return epoch();
            if (frame == null) return 0;
            return switch ((int) (address - BASE)) {
                case 0 -> Integer.toUnsignedLong(frame.id());
                case 4 -> frame.receiver().ordinal();
                case 8 -> frame.frequency();
                case 12 -> frame.bytes().length;
                case 16 -> Integer.toUnsignedLong(frame.capture());
                default -> 0;
            };
        }
    }

    static class RadioFoundryPacket {
        static final int TEXT_LIMIT = 160;
        static final int PCM_LIMIT = 360000;
        static final long EVENT_LIFETIME = 8_192_000;
        private final MethodHandle demodulate;
        private final MethodHandle format;
        final ReceiveKissPeer kiss;
        final ReceiveKissPeer phoneKiss;
        final KissApplicationIngress kissIngress;
        final boolean identifiedKissPeers;
        private String kissOwner;
        final WiredPacketQueue wired = "1".equals(System.getenv("FT3DR_SIM_WIRED_KISS_RX")) ? new WiredPacketQueue() : null;
        private final EnumMap<Receiver, Capture> captures = new EnumMap<>(Receiver.class);
        private final ArrayDeque<PacketEvent> events = new ArrayDeque<>();
        private int nextCapture;
        private int nextEvent;
        private int captureSources = 3;
        private final ArrayList<Integer> sourceWrites = new ArrayList<>();
        private final ArrayDeque<long[]> sourceAttempts = new ArrayDeque<>();
        private final long[] sourceRejected = new long[4];
        private int sourceRejectBits;
        private boolean recordSourceWrites;
        private int probeMask = -1;
        private Receiver probePeer;
        private int probeToken;
        private String probeResult = "unset";
        private boolean guestAvailable = !"1".equals(System.getenv("FT3DR_SIM_PACKET_BOOT_UNAVAILABLE"));
        private int acknowledged;
        private int retireReadOffset = -1;
        private boolean rejectNextAck;
        private boolean dropNextUartAck;
        private boolean holdNextEvent;
        private int hiddenEvent;
        private PacketEvent retiredProbeWindow;
        private int retiredDuringRead;
        private int rejectedAcks;
        private int lostUartAcks;
        private int identicalUartRetries;
        private final byte[] uartRecord = new byte[344];
        private int uartOffset = -1;
        private byte[] retryRecord;

        static final class Capture {
            final int token;
            final int frequency;
            final boolean playback;
            final ByteArrayOutputStream samples = new ByteArrayOutputStream();
            long subscriber;
            long phoneSubscriber;
            int wiredEpoch;

            Capture(int token, int frequency, boolean playback) {
                this.token = token;
                this.frequency = frequency;
                this.playback = playback;
            }
        }
        private boolean offGridHistory;
        record PacketEvent(int id, Receiver receiver, int frequency, byte[] text, long expires) {}

        RadioFoundryPacket(String library) {
            var symbols = SymbolLookup.libraryLookup(Path.of(library), Arena.global());
            var linker = Linker.nativeLinker();
            var address = ValueLayout.ADDRESS;
            var size = ValueLayout.JAVA_LONG;
            demodulate = linker.downcallHandle(symbols.find("packet_demodulate").orElseThrow(),
                FunctionDescriptor.of(size, address, size, address, size));
            format = linker.downcallHandle(symbols.find("packet_to_tnc2").orElseThrow(),
                FunctionDescriptor.of(size, address, size, address, size));
            kiss = "1".equals(System.getenv("FT3DR_SIM_BLE_KISS")) ? new ReceiveKissPeer(symbols) : null;
            phoneKiss = kiss != null && "1".equals(System.getenv("FT3DR_SIM_GUEST_BLUETOOTH"))
                ? new ReceiveKissPeer(symbols) : null;
            kissIngress = kiss != null && "1".equals(System.getenv("FT3DR_SIM_BLE_KISS_INGRESS"))
                ? new KissApplicationIngress() : null;
            identifiedKissPeers = kissIngress != null && "1".equals(System.getenv("FT3DR_SIM_BLE_KISS_PEERS"));
        }

        KissApplicationIngress activeKissIngress() {
            if (kissIngress != null) kissIngress.synchronize(kiss.subscriber());
            return kissIngress;
        }

        private String kissHandoffFrame;
        private long kissHandoffGeneration;
        private boolean kissHandoffReadGeneration;
        private int kissHandoffCount = -1;
        private long kissHandoffCountPc, kissCountReads;
        private int kissStageBoundary = -1, kissStageSkip;
        private long kissStagePc, kissStageStart, kissStagePublished;
        private record KissVersionFault(long generation, long generationPc, long returnPc, long appendCount) {}
        private KissVersionFault kissVersionFault;
        private long kissVersionStep = -1, kissHiddenReadPc = -1;
        private boolean kissRecordRetiredWrites;
        private final ArrayList<long[]> kissRetiredWrites = new ArrayList<>();
        private String kissHandoffResult = "empty";

        String armKissHandoff(String generation, String frame) {
            if (!identifiedKissPeers || !"client-1".equals(kissOwner) || kissHandoffFrame != null)
                return "unavailable";
            long old = Long.parseUnsignedLong(generation);
            if (old == 0 || old != kiss.subscriber()) return "stale";
            if (frame.length() > 1024 || !frame.matches("(?i)c0(?:[0-9a-f]{2})+c0"))
                return "invalid";
            kissHandoffGeneration = old;
            kissHandoffFrame = frame;
            kissHandoffReadGeneration = false;
            kissHandoffCount = -1;
            kissStageBoundary = -1;
            kissRecordRetiredWrites = false;
            kissRetiredWrites.clear();
            kissHandoffResult = "empty";
            return "ok";
        }

        String armKissCountHandoff(String generation, int count, long pc, String frame) {
            if (count != 3 && count != 4) return "invalid";
            String result = armKissHandoff(generation, frame);
            if (result.equals("ok")) {
                kissHandoffCount = count;
                kissHandoffCountPc = pc;
            }
            return result;
        }

        String armKissStageHandoff(String generation, int offset, long pc, int skip, String frame) {
            if ((offset != 16 && offset != 20 && offset != 24) || skip < 0) return "invalid";
            String result = armKissHandoff(generation, frame);
            if (result.equals("ok")) {
                kissStageBoundary = offset;
                kissStagePc = pc;
                kissStageSkip = skip;
            }
            return result;
        }

        void writeKissIngress(Cpu cpu, long address, int size, long value) {
            long offset = address - KissApplicationIngress.BASE;
            if (size == 4 && offset >= 16 && offset <= 28) {
                if (kissHandoffFrame != null && offset == kissStageBoundary && cpu.pc() == kissStagePc
                        && kiss.subscriber() == kissHandoffGeneration && kissStageSkip-- == 0) {
                    kissHandoffResult = replaceKissPeer() + " " + offset + " " + cpu.steps;
                    kissRecordRetiredWrites = true;
                }
                if (kissVersionStep < 0 && offset == 16 && value != 0 && value == kiss.subscriber()) {
                    kissStageStart = cpu.steps;
                    kissStagePublished = 0;
                    kissRecordRetiredWrites = false;
                }
                if (kissRecordRetiredWrites && kissRetiredWrites.size() < 64) {
                    kissRetiredWrites.add(new long[]{cpu.pc(), offset, value});
                }
            }
            if (kissVersionStep >= 0) return;
            KissApplicationIngress ingress = activeKissIngress();
            ingress.write(address, size, value);
            if (size == 4 && offset == 28 && ingress.publication == 1) {
                kissStagePublished = cpu.steps;
            }
        }

        private String replaceKissPeer() {
            String frame = kissHandoffFrame;
            kissHandoffFrame = null;
            String old = Long.toUnsignedString(kissHandoffGeneration);
            if (!kissPeer(new String[]{"KISSPEER", "disconnect", "0", "client-1", old}).equals("ok") ||
                !kissPeer(new String[]{"KISSPEER", "connect", "0", "client-2"}).equals("ok"))
                throw new IllegalStateException("KISS fixture could not switch peer");
            String replacement = kissPeer(new String[]{"KISSPEER", "subscribe", "0", "client-2"});
            if (!kissPeer(new String[]{"KISSPEER", "write", "0", "client-2", replacement, frame}).equals("queued"))
                throw new IllegalStateException("KISS fixture could not queue replacement frame");
            return old + " " + replacement;
        }

        String armKissVersionFault(long generation, long pc, long returnPc, long appendCount) {
            if (generation == 0 || generation != kiss.subscriber()) return "stale";
            if (kissVersionFault != null || kissVersionStep >= 0) return "busy";
            kissVersionFault = new KissVersionFault(generation, pc, returnPc, appendCount);
            kissHiddenReadPc = -1;
            kissRetiredWrites.clear();
            return "ok";
        }

        long readKissIngress(Cpu cpu, long address, int size) {
            long pc = cpu.pc();
            long offset = address - KissApplicationIngress.BASE;
            if (size == 4 && offset == 0 && kissVersionStep >= 0) {
                if (kissHiddenReadPc < 0) kissHiddenReadPc = pc;
                return 0;
            }
            if (size == 4 && offset == 4 && kissVersionFault != null
                    && kissVersionFault.generationPc() == pc && kissVersionFault.generation() == kiss.subscriber()
                    && activeKissIngress().appendWrites >= kissVersionFault.appendCount()
                    && cpu.bus.readWord(cpu.chip.normalize(cpu.reg("er7")), 4) == kissVersionFault.returnPc()) {
                long generation = activeKissIngress().read(address, size);
                kissVersionFault = null;
                kissVersionStep = cpu.steps;
                kissRecordRetiredWrites = true;
                return generation;
            }
            if (size == 4 && offset == 32) {
                kissCountReads++;
                long count = activeKissIngress().read(address, size);
                if (kissHandoffFrame != null && pc == kissHandoffCountPc && count == kissHandoffCount
                        && kiss.subscriber() == kissHandoffGeneration) {
                    kissHandoffResult = replaceKissPeer() + " " + offset + " " + count;
                }
                return count;
            }
            if (size == 4 && kissHandoffFrame != null && kissHandoffCount == -1 && kissStageBoundary == -1) {
                if (offset == 4 && kiss.subscriber() == kissHandoffGeneration) {
                    kissHandoffReadGeneration = true;
                } else if ((offset == 12 || offset == 40) && kissHandoffReadGeneration) {
                    String replacement = replaceKissPeer();
                    long value = activeKissIngress().read(address, size);
                    kissHandoffResult = replacement + " " + offset + " " + value;
                    return value;
                }
            }
            return activeKissIngress().read(address, size);
        }

        String kissPeer(String[] fields) {
            if (!identifiedKissPeers || kissIngress == null) return "unavailable";
            if (fields.length < 4 || !fields[3].matches("client-1|client-2")) return "invalid";
            String action = fields[1];
            String client = fields[3];
            if (action.equals("connect") && fields.length == 4) {
                if (kissOwner != null) return kissOwner.equals(client) ? "connected" : "busy";
                kissOwner = client;
                kiss.connect();
                return "ok";
            }
            if (!client.equals(kissOwner)) return "denied";
            if (action.equals("subscribe") && fields.length == 4) {
                kiss.subscribe();
                activeKissIngress();
                return Long.toUnsignedString(kiss.subscriber());
            }
            if (action.equals("disconnect") && fields.length == 4 && kiss.state() == 1) {
                kiss.disconnect();
                kissOwner = null;
                return "ok";
            }
            if (fields.length < 5) return "invalid";
            long active = kiss.subscriber();
            if (active == 0 || Long.parseUnsignedLong(fields[4]) != active) return "stale";
            if (action.equals("disconnect") && fields.length == 5) {
                kiss.disconnect();
                kissOwner = null;
                activeKissIngress();
                return "ok";
            }
            if (action.equals("take-rx") && fields.length == 5) return kiss.take();
            if (action.equals("take-result") && fields.length == 5)
                return kissIngress.command(new String[]{"KISSRX", "take", fields[2], fields[4]});
            if (action.equals("write") && fields.length == 6)
                return kissIngress.command(new String[]{"KISSRX", "write", fields[2], fields[4], fields[5]});
            return "invalid";
        }

        int kissState() {
            if (kiss == null) return 255;
            return phoneKiss == null ? kiss.state() : Math.max(kiss.state(), phoneKiss.state());
        }

        int standaloneKissState() {
            return kiss == null ? 255 : kiss.state();
        }

        String takeKiss() {
            if (kiss == null) return "empty";
            // Prefer an explicitly attached packet client. Phone-only test clients retain the original take path.
            if (kiss.state() != 0 || phoneKiss == null) return kiss.take();
            return phoneKiss.take();
        }

        void captureSources(Board board, int mask) {
            if (!guestAvailable || mask > 3) return;
            boolean rejected = (sourceRejectBits & (1 << mask)) != 0;
            if (recordSourceWrites) {
                MainTpu4 tpu = board.main.bus.mainTpu4;
                long steps = board.main.steps;
                // This pinned pacing build keeps the scheduler sample in ER5 across the mask helper.
                String digest = board.main.sha256;
                long scheduler = board.main.pc() == 0x822
                    && (digest.equals("63a327092c22e07e50e634d8219a3ac4ae5b1a2b1c5673618d6fea499a4932e2")
                        || digest.equals("9d738d734e1132663709f825b210f4217da674371a146f45c01ea5b094ef1c86"))
                    ? board.main.reg("er5") & 0xffffffffL : -1;
                if (sourceAttempts.size() == 128) sourceAttempts.removeFirst();
                sourceAttempts.addLast(new long[]{steps, tpu == null ? -1 : tpu.total(steps), mask, rejected ? 1 : 0, scheduler});
            }
            if (rejected) {
                sourceRejected[mask]++;
                return;
            }
            if (recordSourceWrites && sourceWrites.size() < 32) sourceWrites.add(mask);
            int disabled = captureSources & ~mask;
            captureSources = mask;
            for (Receiver receiver : Receiver.values()) {
                if ((disabled & (1 << receiver.ordinal())) != 0) gap(receiver);
            }
            if (probeMask == mask) {
                probeMask = -1;
                Receiver selected = probePeer == Receiver.A ? Receiver.B : Receiver.A;
                boolean retained = captures.containsKey(selected);
                int admitted = arm(board, selected, false);
                finish(board, probePeer, probeToken);
                probeResult = retained + " " + admitted + " " + takeKiss();
            }
        }

        void gap(Receiver receiver) {
            captures.remove(receiver);
            events.removeIf(event -> event.receiver() == receiver);
            if (kiss != null) kiss.gap(receiver);
            if (phoneKiss != null) phoneKiss.gap(receiver);
            if (wired != null) wired.gap(receiver);
        }

        void setGuestAvailability(boolean available) {
            guestAvailable = available;
            if (!available) {
                for (Receiver receiver : Receiver.values()) gap(receiver);
                acknowledged = 0;
                retiredProbeWindow = null;
            }
        }

        void refresh(Board board) {
            int locks = board.main.sleeping ? 0 : board.lockMask();
            for (Receiver receiver : Receiver.values()) {
                Capture capture = captures.get(receiver);
                if (capture != null && (!ready(board, receiver, locks)
                        || capture.frequency != board.frequency(receiver)
                        || (capture.playback && !board.receiveAudioGate()))) {
                    gap(receiver);
                }
            }
            events.removeIf(event -> event.expires() <= board.main.steps);
            if (kiss != null) kiss.expire(board.main.steps);
            if (phoneKiss != null) phoneKiss.expire(board.main.steps);
            if (wired != null) wired.expire(board.main.steps);
        }

        void playbackClosed() {
            for (Receiver receiver : Receiver.values()) {
                Capture capture = captures.get(receiver);
                if (capture != null && capture.playback) gap(receiver);
            }
        }

        int arm(Board board, Receiver receiver, boolean playback) {
            gap(receiver);
            int frequency = board.frequency(receiver);
            if (!guestAvailable || (captureSources & (1 << receiver.ordinal())) == 0
                    || frequency == 0 || board.main.sleeping || !ready(board, receiver, board.lockMask())
                    || (playback && !board.receiveAudioGate())) return 0;
            if (++nextCapture == 0) nextCapture++;
            captures.put(receiver, new Capture(nextCapture, frequency, playback));
            return nextCapture;
        }

        private boolean ready(Board board, Receiver receiver, int locks) {
            int index = receiver.ordinal();
            int[] progress = board.receivePll.chips[index].progress;
            return (locks & (1 << index)) != 0 && progress[0] == 0 && progress[1] == 0;
        }

        void pcm(Receiver receiver, int token, Path path) throws IOException {
            Capture capture = captures.get(receiver);
            if (capture == null || capture.token != token) return;
            long size = Files.size(path);
            if (size <= 0 || (size & 1) != 0 || size > PCM_LIMIT - capture.samples.size()) {
                gap(receiver);
                return;
            }
            try (var input = Files.newInputStream(path)) {
                byte[] data = input.readNBytes((int) size + 1);
                if (data.length != size) gap(receiver);
                else {
                    if (capture.samples.size() == 0) {
                        if (kiss != null) capture.subscriber = kiss.subscriber();
                        if (phoneKiss != null) capture.phoneSubscriber = phoneKiss.subscriber();
                        if (wired != null) capture.wiredEpoch = wired.epoch();
                    }
                    capture.samples.writeBytes(data);
                }
            }
        }

        void finish(Board board, Receiver receiver, int token) {
            Capture capture = captures.get(receiver);
            if (capture == null || capture.token != token) return;
            byte[] pcm = capture.samples.toByteArray();
            capture.samples.reset();
            if (pcm.length == 0 || (events.size() >= 4 && capture.subscriber == 0
                    && capture.phoneSubscriber == 0 && capture.wiredEpoch == 0)) return;
            try (Arena storage = Arena.ofConfined()) {
                var samples = storage.allocate(pcm.length, 2);
                samples.copyFrom(MemorySegment.ofArray(pcm));
                var frame = storage.allocate(512);
                long length = (long) demodulate.invokeExact(samples, (long) pcm.length / 2, frame, frame.byteSize());
                if (length <= 0 || length > frame.byteSize()) return;
                long expires = board.main.steps + EVENT_LIFETIME;
                if (wired != null) wired.offer(capture.wiredEpoch, receiver, capture.frequency, capture.token,
                    frame, length, expires);
                if (kiss != null) kiss.offer(capture.subscriber, receiver, capture.frequency, frame, length, expires);
                if (phoneKiss != null) phoneKiss.offer(capture.phoneSubscriber, receiver, capture.frequency,
                    frame, length, expires);
                var output = storage.allocate(512);
                long chars = (long) format.invokeExact(frame, length, output, output.byteSize());
                if (chars <= 0 || chars > TEXT_LIMIT) return;
                byte[] message = output.asSlice(0, chars).toArray(ValueLayout.JAVA_BYTE);
                for (byte character : message) {
                    if (character < 32 || character > 126) return;
                }
                if (events.size() < 4) {
                    if (++nextEvent == 0) nextEvent++;
                    int frequency = capture.frequency + (offGridHistory ? 100 : 0);
                    offGridHistory = false;
                    events.add(new PacketEvent(nextEvent, receiver, frequency, message, expires));
                    if (holdNextEvent) {
                        holdNextEvent = false;
                        hiddenEvent = nextEvent;
                    }
                }
            } catch (Throwable error) {
                throw new IllegalStateException("RadioFoundry packet decoder failed", error);
            }
        }

        void acknowledge(int id) {
            PacketEvent head = events.peek();
            if (head != null && head.id() == id && rejectNextAck) {
                rejectNextAck = false;
                rejectedAcks++;
                events.remove();
                acknowledged = 0;
                return;
            }
            acknowledged = head != null && head.id() == id ? events.remove().id() : 0;
        }

        void mainByte(int value) {
            if (value == 0xe2) uartOffset = 0;
            else if (value > 15 || uartOffset == uartRecord.length) uartOffset = -1;
            else if (uartOffset >= 0) uartRecord[uartOffset++] = (byte) value;
        }

        boolean dropSubByte(int value) {
            if (uartOffset != uartRecord.length || value != (0x80 | uartRecord[0] << 4 | uartRecord[1]))
                return false;
            uartOffset = -1;
            if (dropNextUartAck) {
                dropNextUartAck = false;
                lostUartAcks++;
                retryRecord = uartRecord.clone();
                return true;
            }
            if (retryRecord != null && Arrays.equals(retryRecord, uartRecord)) {
                identicalUartRetries++;
                retryRecord = null;
            }
            return false;
        }

        void read(long address, byte[] value) {
            Arrays.fill(value, (byte) 0);
            if (!guestAvailable) {
                if (value.length == 1 && (address == SIM_PACKET_RX || address == SIM_PACKET_RX_SOURCES)) {
                    value[0] = (byte) 255;
                }
                return;
            }
            if (address == SIM_PACKET_RX_SOURCES && value.length == 1) {
                value[0] = (byte) captureSources;
                return;
            }
            if (address == SIM_PACKET_RX_ACK && value.length == 4) {
                ByteBuffer.wrap(value).putInt(acknowledged);
                return;
            }
            PacketEvent event = events.peek();
            if (address == SIM_PACKET_RX) retiredProbeWindow = null;
            if (address >= SIM_PACKET_RX_TEXT && retiredProbeWindow != null) event = retiredProbeWindow;
            if (event == null || event.id() == hiddenEvent) return;
            if (retireReadOffset >= 0 && address == SIM_PACKET_RX_TEXT + retireReadOffset && value.length == 1) {
                int offset = retireReadOffset;
                retireReadOffset = -1;
                retiredDuringRead++;
                retiredProbeWindow = events.remove();
                value[0] = event.text().length > offset ? event.text()[offset] : 32;
                return;
            }
            int offset = (int) (address - SIM_PACKET_RX);
            if (value.length == 1) {
                if (offset == 0) value[0] = 1;
                else if (offset == 1) value[0] = (byte) event.receiver().ordinal();
                else if (offset == 2) value[0] = (byte) event.text().length;
                else if (address >= SIM_PACKET_RX_TEXT && address - SIM_PACKET_RX_TEXT < event.text().length)
                    value[0] = event.text()[(int) (address - SIM_PACKET_RX_TEXT)];
            } else if (value.length == 4) {
                if (offset == 4) ByteBuffer.wrap(value).putInt(event.frequency());
                else if (offset == 8) ByteBuffer.wrap(value).putInt(event.id());
            }
        }
    }

    static class ReceiveVoice {
        static final int PCM_FRAMES = 160;
        static final int QUEUE_LIMIT = 8;
        private Receiver receiver;
        private int frequency, sequence, sampleOffset, admitted;
        private long tuneGeneration;
        private short[] samples = new short[0];
        private final ArrayDeque<short[]> queue = new ArrayDeque<>();

        int start(Board board, Receiver selected, int hz) {
            int bit = 1 << selected.ordinal();
            if (hz <= 0 || board.frequency(selected) != hz || (board.lockMask() & bit) == 0) return 0;
            receiver = selected;
            frequency = hz;
            tuneGeneration = board.receiveTunes[selected.ordinal()];
            clearPcm();
            if (++sequence == 0) ++sequence;
            return sequence;
        }

        boolean load(Board board, int token, Path path) throws IOException {
            if (token != sequence || receiver == null || !current(board)
                    || !Files.isRegularFile(path, java.nio.file.LinkOption.NOFOLLOW_LINKS)) return false;
            long size = Files.size(path);
            if (size <= 0 || (size & 1) != 0 || size > 172800) return false;
            byte[] pcm;
            try (var input = Files.newInputStream(path)) { pcm = input.readNBytes((int) size + 1); }
            if (pcm.length != size) return false;
            clearPcm();
            samples = unpack(pcm);
            admitted = samples.length / PCM_FRAMES;
            return true;
        }

        String enqueue(Board board, Receiver selected, int hz, int token, Path path) throws IOException {
            if (!owns(board, selected, hz, token)) return "stale";
            if (queue.size() + (sampleOffset < samples.length ? 1 : 0) >= QUEUE_LIMIT) return "full";
            if (!Files.isRegularFile(path, java.nio.file.LinkOption.NOFOLLOW_LINKS)) return "invalid";
            byte[] pcm;
            try (var input = Files.newInputStream(path, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                pcm = input.readNBytes(PCM_FRAMES * Short.BYTES + 1);
            }
            return enqueue(board, selected, hz, token, pcm);
        }

        String enqueue(Board board, Receiver selected, int hz, int token, byte[] pcm) {
            if (!owns(board, selected, hz, token)) return "stale";
            if (queue.size() + (sampleOffset < samples.length ? 1 : 0) >= QUEUE_LIMIT) return "full";
            if (pcm.length != PCM_FRAMES * Short.BYTES) return "invalid";
            queue.add(unpack(pcm));
            return "accepted " + ++admitted;
        }

        private boolean owns(Board board, Receiver selected, int hz, int token) {
            return receiver == selected && frequency == hz && token == sequence && current(board);
        }

        private static short[] unpack(byte[] pcm) {
            var block = new short[pcm.length / Short.BYTES];
            ByteBuffer.wrap(pcm).order(ByteOrder.LITTLE_ENDIAN).asShortBuffer().get(block);
            return block;
        }

        private void clearPcm() {
            queue.clear();
            samples = new short[0];
            sampleOffset = 0;
            admitted = 0;
        }

        void read(Board board, long address, byte[] value) {
            if (receiver == null || admitted == 0 || !current(board)) return;
            int offset = (int) (address - SIM_DMR_VOICE);
            if (value.length == 1 && offset == 0) value[0] = 1;
            else if (value.length == 1 && offset == 1) value[0] = (byte) receiver.ordinal();
            else if (value.length == 4) {
                int field = switch (offset) {
                    case 4 -> sequence;
                    case 8 -> frequency;
                    case 12 -> admitted;
                    default -> 0;
                };
                ByteBuffer.wrap(value).putInt(field);
            }
        }

        boolean stop(Board board, int token) {
            if (receiver == null || token != sequence || !current(board)) return false;
            invalidate(receiver);
            return true;
        }

        private boolean current(Board board) {
            return board.frequency(receiver) == frequency && board.receiveTunes[receiver.ordinal()] == tuneGeneration;
        }

        void invalidate(Receiver changed) {
            if (receiver == changed) {
                receiver = null;
                clearPcm();
            }
        }

        int next(Board board, int selected, int analog) {
            if (receiver == null || receiver.ordinal() != selected) return analog;
            if (!current(board)) {
                invalidate(receiver);
                return analog;
            }
            if (sampleOffset == samples.length) {
                if (queue.isEmpty()) return analog;
                samples = queue.remove();
                sampleOffset = 0;
            }
            return samples[sampleOffset++];
        }
    }

    static class DmrCallAdmission {
        static final long BASE = 0xffcb00;
        static final long METADATA_BASE = 0xffcc00;
        static final int STRIDE = 64;
        private static final int PENDING = 1, ACCEPTED = 2, REFUSED = 3;
        private static final int INGRESS_LIMIT = 16, IN_FLIGHT_LIMIT = 8;
        private record Call(int id, Receiver receiver, int generation, int frequency,
                            int source, int destination, int attributes, int flags) {}
        private record Frame(int id, String hex) {}
        private record Position(int latitude, int longitude, int error) {}
        private record DecisionHandoff(Receiver receiver, int offset, int source, int destination) {}
        private final ReceiveVoice voice;
        private final boolean metadataEnabled = "1".equals(System.getenv("FT3DR_SIM_DMR_CALL_METADATA"));
        private final ByteBuffer metadata = ByteBuffer.allocate(STRIDE);
        private int aliasStatus, metadataSerial;
        private String alias = "";
        private Position position;
        private final ArrayDeque<Frame> encoded = new ArrayDeque<>();
        private final ArrayDeque<Integer> inFlight = new ArrayDeque<>();
        private Call call;
        private boolean enabled = true;
        private boolean readingProbe;
        private int sequence, frameSequence, state, stagedId, stagedGeneration, stagedTicket;
        private int ticket, voiceToken, dispatched, completed;
        private final int[] ticketReads = new int[2];
        private final int[] readTickets = new int[2];
        private DecisionHandoff decisionHandoff;
        private String decisionReplacement = "empty";
        private boolean traceDecision;

        DmrCallAdmission(ReceiveVoice voice) { this.voice = voice; }

        static boolean contains(long address, int size) {
            return size == 4 && address >= BASE && address < BASE + 2L * STRIDE && (address & 3) == 0;
        }

        static boolean containsMetadata(long address, int size) {
            return size == 4 && address >= METADATA_BASE && address < METADATA_BASE + 2L * STRIDE
                && (address & 3) == 0;
        }

        long readMetadata(long address) {
            if (!metadataEnabled || !enabled || state != ACCEPTED || call == null ||
                (address - METADATA_BASE) / STRIDE != call.receiver().ordinal()) return 0;
            int offset = (int) ((address - METADATA_BASE) % STRIDE);
            return switch (offset) {
                case 0 -> Integer.toUnsignedLong(call.generation());
                case 4 -> Integer.toUnsignedLong(ticket);
                case 8 -> Integer.toUnsignedLong(call.id());
                case 12 -> 1;
                default -> Integer.toUnsignedLong(metadata.getInt(offset));
            };
        }

        private void publishMetadata() {
            if (++metadataSerial == 0) ++metadataSerial;
            Arrays.fill(metadata.array(), (byte) 0);
            metadata.putInt(16, metadataSerial);
            metadata.put(20, (byte) aliasStatus);
            metadata.put(21, (byte) alias.length());
            if (position != null) {
                metadata.put(22, (byte) 1);
                metadata.put(23, (byte) position.error());
                metadata.putInt(24, position.latitude());
                metadata.putInt(28, position.longitude());
            }
            metadata.put(32, alias.getBytes(StandardCharsets.US_ASCII), 0, alias.length());
        }

        private String setMetadata(String action, String[] fields) {
            if (!metadataEnabled) return "unavailable";
            if (fields.length < 6) return "invalid";
            if (state != ACCEPTED || Integer.parseUnsignedInt(fields[4]) != call.generation() ||
                Integer.parseUnsignedInt(fields[5]) != ticket) return "stale";
            if (action.equals("alias")) {
                if (fields.length != 8) return "invalid";
                int status = field(fields[6], 2);
                if (status < 0 || (status == 0 ? !fields[7].equals("-") :
                    !fields[7].matches("(?:[A-Fa-f0-9]{2}){1,31}"))) return "invalid";
                byte[] bytes = status == 0 ? new byte[0] : java.util.HexFormat.of().parseHex(fields[7]);
                for (byte value : bytes)
                    if (value < 32 || value > 126) return "invalid";
                String decoded = new String(bytes, StandardCharsets.US_ASCII);
                if ((status < 2 && aliasStatus == 2) || (status == aliasStatus && decoded.equals(alias)))
                    return "unchanged";
                aliasStatus = status;
                alias = decoded;
            } else {
                if (fields.length != 9) return "invalid";
                int latitude = Integer.parseInt(fields[6]), longitude = Integer.parseInt(fields[7]);
                int error = field(fields[8], 7);
                if (latitude < -900_000_000 || latitude > 900_000_000 ||
                    longitude < -1_800_000_000 || longitude > 1_800_000_000 || error < 0) return "invalid";
                var next = new Position(latitude, longitude, error);
                if ((latitude == 0 && longitude == 0) || next.equals(position)) return "unchanged";
                position = next;
            }
            publishMetadata();
            return "published " + Integer.toUnsignedString(metadataSerial);
        }

        boolean enabled() { return enabled; }

        private boolean owns(int id) {
            return enabled && call != null && call.id() == id;
        }

        private boolean registerIsCurrent(long address) {
            return enabled && call != null && (address - BASE) / STRIDE == call.receiver().ordinal();
        }

        void retire(Board board, Receiver receiver) {
            if (call == null || call.receiver() != receiver) return;
            if (voiceToken != 0) voice.stop(board, voiceToken);
            call = null;
            state = stagedId = ticket = voiceToken = 0;
            aliasStatus = metadataSerial = 0;
            alias = "";
            position = null;
            Arrays.fill(metadata.array(), (byte) 0);
            encoded.clear();
            inFlight.clear();
        }

        long read(Board board, long address) {
            int offset = (int) ((address - BASE) % STRIDE);
            if (offset == 0) return enabled ? 1 : 0;
            if (offset == 8 && enabled) {
                return Integer.toUnsignedLong((int) board.receiveTunes[(int) ((address - BASE) / STRIDE)]);
            }
            if (!registerIsCurrent(address)) return 0;
            return switch (offset) {
                case 4 -> Integer.toUnsignedLong(call.id());
                case 12 -> call.frequency();
                case 16 -> call.source();
                case 20 -> call.destination();
                case 24 -> Integer.toUnsignedLong(call.attributes());
                case 28 -> call.flags();
                case 48 -> state;
                case 56 -> {
                    if (!readingProbe && ticket != 0) {
                        int owner = call.receiver().ordinal();
                        ticketReads[owner]++;
                        readTickets[owner] = ticket;
                    }
                    yield Integer.toUnsignedLong(ticket);
                }
                default -> 0;
            };
        }

        void write(Board board, long address, int value) {
            if (!registerIsCurrent(address)) return;
            int offset = (int) ((address - BASE) % STRIDE);
            if (offset == 52 && state == ACCEPTED && value == ticket) {
                retire(board, call.receiver());
                return;
            }
            if (state != PENDING) return;
            if (offset == 32) {
                stagedId = value;
                stagedGeneration = stagedTicket = 0;
                return;
            }
            if (stagedId != call.id()) return;
            switch (offset) {
                case 36 -> stagedGeneration = value;
                case 40 -> stagedTicket = value;
                case 44 -> {
                    if (stagedGeneration != call.generation()) return;
                    if (value == 0 && stagedTicket == 0) {
                        state = REFUSED;
                        encoded.clear();
                    } else if (value == 1 && stagedTicket != 0) {
                        int token = voice.start(board, call.receiver(), call.frequency());
                        if (token == 0) return;
                        voiceToken = token;
                        ticket = stagedTicket;
                        state = ACCEPTED;
                    }
                }
                default -> { }
            }
        }

        void observeDecisionWrite(Board board, long address, int value) {
            if (!traceDecision || !registerIsCurrent(address)) return;
            int offset = (int) ((address - BASE) % STRIDE);
            if (offset < 32 || offset > 44) return;
            System.out.printf("DMR DECISION %s %08x %d %d %d%n",
                call.receiver(), board.main.pc(), call.id(), offset, value);
            var armed = decisionHandoff;
            if (state != PENDING || armed == null || armed.receiver() != call.receiver()
                    || armed.offset() != offset) return;
            var old = call;
            retire(board, old.receiver());
            if (++sequence == 0) ++sequence;
            call = new Call(sequence, old.receiver(), old.generation(), old.frequency(),
                armed.source(), armed.destination(), old.attributes(), old.flags());
            state = PENDING;
            frameSequence = dispatched = completed = 0;
            decisionHandoff = null;
            decisionReplacement = old.id() + " " + call.id() + " " + call.generation();
        }

        private static int field(String value, int maximum) {
            if (value.equals("-")) return -1;
            int parsed = Integer.parseInt(value);
            if (parsed < 0 || parsed > maximum) throw new IllegalArgumentException("DMR metadata outside fixture bounds");
            return parsed;
        }

        private String stage(Board board, String[] fields) {
            if (fields.length != 12) return "invalid";
            Receiver receiver = Receiver.valueOf(fields[3]);
            int frequency = Integer.parseInt(fields[4]);
            int generation = (int) board.receiveTunes[receiver.ordinal()];
            if (generation == 0 || board.frequency(receiver) != frequency) return "stale";
            String origin = fields[11];
            if (origin.equals("sync")) return "awaiting-lc";
            if (!origin.equals("header") && !origin.equals("late")) return "invalid";
            int sync = field(fields[5], 4), slot = field(fields[6], 2), color = field(fields[7], 15);
            int kind = field(fields[8], 3), source = field(fields[9], 0xffffff), destination = field(fields[10], 0xffffff);
            if (sync == 0 || slot == 0 || kind <= 0 || source <= 0 || destination <= 0
                    || ((kind == 3) != (destination == 0xffffff))) return "invalid";
            if (call != null && state != REFUSED) return "busy";
            if (call != null) retire(board, call.receiver());
            if (++sequence == 0) ++sequence;
            int validity = 7 | (sync >= 0 ? 8 : 0) | (slot >= 0 ? 16 : 0) | (color >= 0 ? 32 : 0)
                | (origin.equals("late") ? 64 : 0);
            int attributes = kind | (Math.max(0, sync) << 8) | (Math.max(0, slot) << 16) | (Math.max(0, color) << 24);
            call = new Call(sequence, receiver, generation, frequency, source, destination, attributes, validity);
            state = PENDING;
            frameSequence = dispatched = completed = 0;
            return "queued " + Integer.toUnsignedString(sequence) + " " + Integer.toUnsignedString(generation);
        }

        String command(Board board, String[] fields) {
            String action = fields[1];
            if (board.bootProbe && action.equals("decision-handoff-arm") && fields.length == 7) {
                int offset = Integer.parseInt(fields[4]);
                if (offset < 32 || offset > 44 || (offset & 3) != 0) return "invalid";
                int source = field(fields[5], 0xffffff), destination = field(fields[6], 0xffffff);
                if (source <= 0 || destination <= 0 || destination == 0xffffff) return "invalid";
                decisionHandoff = new DecisionHandoff(Receiver.valueOf(fields[3]), offset, source, destination);
                decisionReplacement = "armed";
                traceDecision = true;
                return "ok";
            }
            if (board.bootProbe && action.equals("decision-handoff-result") && fields.length == 3)
                return decisionReplacement;
            if (action.equals("mode") && fields.length == 4) {
                if (!fields[3].matches("on|off")) return "invalid";
                boolean next = fields[3].equals("on");
                if (enabled != next) {
                    if (call != null) retire(board, call.receiver());
                    for (Receiver receiver : Receiver.values()) voice.invalidate(receiver);
                    enabled = next;
                }
                return "ok";
            }
            if (!enabled) return "unavailable";
            if (action.equals("stage")) return stage(board, fields);
            if (action.equals("reads") && fields.length == 4) {
                int owner = Receiver.valueOf(fields[3]).ordinal();
                return ticketReads[owner] + " " + Integer.toUnsignedString(readTickets[owner]);
            }
            if (fields.length < 4) return "invalid";
            if (!owns(Integer.parseUnsignedInt(fields[3]))) return "stale";
            return switch (action) {
                case "alias", "gps" -> setMetadata(action, fields);
                case "status" -> fields.length == 4
                    ? state + " " + encoded.size() + " " + dispatched + " " + completed + " " + Integer.toUnsignedString(ticket)
                    : "invalid";
                case "put" -> {
                    if (fields.length != 5 || !fields[4].matches("[0-9a-fA-F]{18}")) yield "invalid";
                    if (state == REFUSED) yield "refused";
                    if (encoded.size() >= INGRESS_LIMIT) yield "busy";
                    encoded.add(new Frame(++frameSequence, fields[4]));
                    yield "queued";
                }
                case "take" -> {
                    if (fields.length != 4) yield "invalid";
                    if (state != ACCEPTED || encoded.isEmpty()) yield "empty";
                    if (inFlight.size() >= IN_FLIGHT_LIMIT) yield "busy";
                    Frame frame = encoded.removeFirst();
                    inFlight.add(frame.id());
                    dispatched++;
                    yield frame.id() + " " + Integer.toUnsignedString(ticket) + " " + frame.hex();
                }
                case "pcm" -> {
                    if (fields.length != 8 || fields[7].length() != ReceiveVoice.PCM_FRAMES * 4) yield "invalid";
                    int generation = Integer.parseUnsignedInt(fields[4]);
                    int requestedTicket = Integer.parseUnsignedInt(fields[5]);
                    int frame = Integer.parseUnsignedInt(fields[6]);
                    if (state != ACCEPTED || generation != call.generation() || requestedTicket != ticket
                            || !inFlight.contains(frame)) yield "stale";
                    if (inFlight.getFirst() != frame) yield "busy";
                    String reply = voice.enqueue(board, call.receiver(), call.frequency(), voiceToken,
                        java.util.HexFormat.of().parseHex(fields[7]));
                    if (reply.startsWith("accepted ")) {
                        inFlight.removeFirst();
                        completed++;
                    }
                    yield reply;
                }
                case "end" -> {
                    if (fields.length != 4) yield "invalid";
                    retire(board, call.receiver());
                    yield "ok";
                }
                default -> "invalid";
            };
        }
    }

    static class DmrNativeBurstInput {
        static final long BASE = 0xffcd00;
        static final int STRIDE = 64;
        static final long BINDING_BASE = 0xffcd80;
        static final int BINDING_STRIDE = 16;
        private static final int CAPACITY = 16;

        private enum Role {
            NONE(0), PRIMARY(1), SECONDARY(2), RETRY(3), BLOCK(4);

            final int code;
            Role(int code) { this.code = code; }
        }

        private record Burst(int id, int frequency, int time, int attributes, int flags,
                             byte[] payload, int stream, Role role) {}
        private record StreamBinding(int id, int slot, int color) {}

        private static class Withdrawal {
            final int receiver;
            final boolean binding;
            final long triggerPc, rejectionPc;
            int id, epoch;
            boolean versionRead;
            long triggerStep = -1, rejectionStep = -1, nextPc = -1;

            Withdrawal(int receiver, boolean binding, long triggerPc, long rejectionPc) {
                this.receiver = receiver;
                this.binding = binding;
                this.triggerPc = triggerPc;
                this.rejectionPc = rejectionPc;
            }

            void trigger(Board board, int owner, int item, int tuneEpoch, boolean bindingRead) {
                if (triggerStep < 0 && receiver == owner && binding == bindingRead && board.main.pc() == triggerPc) {
                    id = item;
                    epoch = tuneEpoch;
                    triggerStep = board.main.steps;
                }
            }

            boolean withdraws(int owner, boolean bindingRead) {
                if (triggerStep < 0 || receiver != owner || binding != bindingRead) return false;
                if (binding && versionRead) return false; // Restore binding for the next poll.
                versionRead = true;
                return true;
            }

            void instruction(long pc, long steps) {
                if (!versionRead || nextPc >= 0) return;
                if (rejectionStep >= 0) nextPc = pc;
                else if (pc == rejectionPc) rejectionStep = steps;
            }

            String status() {
                return Integer.toUnsignedString(id) + " " + Integer.toUnsignedString(epoch) + " "
                    + triggerStep + " " + rejectionStep + " " + nextPc;
            }
        }

        private static class Context {
            final ArrayDeque<Burst> queue = new ArrayDeque<>();
            final StreamBinding[] streams = new StreamBinding[2];
            long observedTune = -1;
            int epoch;

            void retire() {
                queue.clear();
                Arrays.fill(streams, null);
                if (++epoch == 0) ++epoch;
            }

            StreamBinding binding(int id) {
                for (StreamBinding stream : streams)
                    if (stream != null && stream.id() == id) return stream;
                return null;
            }
        }

        private final Context[] contexts = {new Context(), new Context()};
        private final ArrayDeque<String> acknowledged = new ArrayDeque<>();
        private Withdrawal withdrawal;
        private int sequence;
        private int nextStream;

        static boolean contains(long address, int size) {
            return size == 4 && address >= BASE && address < BASE + 2L * STRIDE && (address & 3) == 0;
        }

        static boolean containsBinding(long address, int size) {
            return size == 4 && address >= BINDING_BASE &&
                address < BINDING_BASE + 2L * BINDING_STRIDE && (address & 3) == 0;
        }

        private Context current(Board board, int receiver) {
            Context context = contexts[receiver];
            long tune = board.receiveTunes[receiver];
            if (tune != context.observedTune) {
                context.observedTune = tune;
                context.retire();
            }
            return context;
        }

        long read(Board board, long address) {
            int receiver = (int) ((address - BASE) / STRIDE);
            Context context = current(board, receiver);
            int offset = (int) ((address - BASE) % STRIDE);
            return switch (offset) {
                case 0 -> withdrawal != null && withdrawal.withdraws(receiver, false) ? 0 : 1;
                case 4 -> Integer.toUnsignedLong(context.epoch);
                case 60 -> context.queue.size();
                default -> {
                    Burst head = context.queue.peekFirst();
                    if (head == null) yield 0;
                    if (withdrawal != null && offset == 32)
                        withdrawal.trigger(board, receiver, head.id(), context.epoch, true);
                    yield switch (offset) {
                        case 8 -> Integer.toUnsignedLong(head.id());
                        case 12 -> head.frequency();
                        case 16 -> Integer.toUnsignedLong(head.time());
                        case 20 -> Integer.toUnsignedLong(head.attributes());
                        case 24 -> Integer.toUnsignedLong(head.flags());
                        case 28 -> Integer.toUnsignedLong(context.epoch);
                        case 32, 36, 40, 44, 48, 52 ->
                            Integer.toUnsignedLong(ByteBuffer.wrap(head.payload()).getInt(offset - 32));
                        default -> 0;
                    };
                }
            };
        }

        long readBinding(Board board, long address) {
            int offset = (int) (address - BINDING_BASE);
            Context context = current(board, offset / BINDING_STRIDE);
            int field = offset % BINDING_STRIDE;
            if (field == 0) return withdrawal != null && withdrawal.withdraws(offset / BINDING_STRIDE, true) ? 0 : 1;
            Burst head = context.queue.peekFirst();
            if (head == null) return 0;
            return switch (field) {
                case 4 -> Integer.toUnsignedLong(head.id());
                case 8 -> Integer.toUnsignedLong(head.stream());
                case 12 -> head.role().code;
                default -> 0;
            };
        }

        void write(Board board, long address, int value) {
            int offset = (int) ((address - BASE) % STRIDE);
            int receiver = (int) ((address - BASE) / STRIDE);
            Context context = current(board, receiver);
            if (offset == 60 && value == context.epoch) {
                context.retire();
            } else if (offset == 56 && !context.queue.isEmpty() && context.queue.getFirst().id() == value) {
                context.queue.removeFirst();
                if (withdrawal != null)
                    withdrawal.trigger(board, receiver, value, context.epoch, false);
                if (board.main.bus.dmrCollectorProbe != null)
                    board.main.bus.dmrCollectorProbe.consume(Receiver.values()[receiver], value);
                if (board.bootProbe) {
                    if (acknowledged.size() == CAPACITY) acknowledged.removeFirst();
                    acknowledged.addLast(Receiver.values()[receiver] + ":" + Integer.toUnsignedString(value)
                        + ":" + board.main.steps);
                }
            }
        }

        private String offer(Board board, Receiver receiver, Context context, String[] fields,
                             Role role, int stream) {
            int frequency = Integer.parseInt(fields[4]);
            int epoch = Integer.parseUnsignedInt(fields[5]);
            if (epoch != context.epoch || frequency != board.frequency(receiver)) return "stale";
            int type = Integer.parseInt(fields[6]);
            int length = switch (type) {
                case 3, 6, 7 -> 12;
                case 8 -> 18;
                case 10 -> 24;
                default -> 0;
            };
            if (length == 0 || fields[11].length() != 2 * length) return "invalid";
            int slot = DmrCallAdmission.field(fields[7], 2), color = DmrCallAdmission.field(fields[8], 15);
            int sync = DmrCallAdmission.field(fields[9], 4), integrity = DmrCallAdmission.field(fields[10], 1);
            if (slot == 0 || sync == 0) return "invalid";
            byte[] payload = java.util.HexFormat.of().parseHex(fields[11]);
            if ((role == Role.PRIMARY || role == Role.RETRY) && (type != 6 || slot < 1 || color < 0))
                return "invalid";
            if ((role == Role.SECONDARY && type != 6) ||
                (role == Role.BLOCK && type != 7 && type != 8 && type != 10))
                return "invalid";
            if (role != Role.NONE && role != Role.PRIMARY) {
                StreamBinding binding = context.binding(stream);
                if (binding == null) return "stale";
                if ((slot > 0 && slot != binding.slot()) || (color >= 0 && color != binding.color()))
                    return "invalid";
            }
            if (context.queue.size() == CAPACITY) return "busy";
            var pll = board.receivePll;
            if (board.main.sleeping || frequency == 0 || pll == null ||
                !pll.chips[receiver.ordinal()].locked(board.main.steps)) return "unlocked";
            int attributes = type << 24 | length << 16 | Math.max(0, slot) << 8 | Math.max(0, color);
            int flags = (slot > 0 ? 1 : 0) | (color >= 0 ? 2 : 0) | (sync > 0 ? 4 : 0) | (integrity >= 0 ? 8 : 0)
                | Math.max(0, sync) << 8 | Math.max(0, integrity) << 16;
            if (role == Role.PRIMARY) {
                if (nextStream == -1) return "exhausted";
                stream = ++nextStream;
                context.streams[slot - 1] = new StreamBinding(stream, slot, color);
            }
            if (++sequence == 0) ++sequence;
            context.queue.addLast(new Burst(sequence, frequency, (int) (board.main.steps / 8192),
                attributes, flags, Arrays.copyOf(payload, 24), stream, role));
            String accepted = "queued " + Integer.toUnsignedString(sequence);
            return role == Role.NONE ? accepted : accepted + " " + Integer.toUnsignedString(stream);
        }

        String command(Board board, String[] fields) {
            if (fields.length < 4) return "invalid";
            Receiver receiver = Receiver.valueOf(fields[3]);
            Context context = current(board, receiver.ordinal());
            if (board.bootProbe && fields[1].equals("withdraw-arm") && fields.length == 7) {
                if (!fields[4].matches("binding|consume")) return "invalid";
                withdrawal = new Withdrawal(receiver.ordinal(), fields[4].equals("binding"),
                    Long.decode(fields[5]), Long.decode(fields[6]));
                return "ok";
            }
            if (board.bootProbe && fields[1].equals("withdraw-state") && fields.length == 4)
                return withdrawal == null ? "empty" : withdrawal.status();
            if (board.bootProbe && fields[1].equals("withdraw-clear") && fields.length == 4) {
                withdrawal = null;
                return "ok";
            }
            if (fields[1].equals("context") && fields.length == 4)
                return board.frequency(receiver) + " " + Integer.toUnsignedString(context.epoch);
            if (fields[1].equals("put") && fields.length == 12)
                return offer(board, receiver, context, fields, Role.NONE, 0);
            if (fields[1].equals("put-bound") && fields.length == 14) {
                Role role = switch (fields[12]) {
                    case "primary" -> Role.PRIMARY;
                    case "secondary" -> Role.SECONDARY;
                    case "retry" -> Role.RETRY;
                    case "block" -> Role.BLOCK;
                    default -> Role.NONE;
                };
                if (role == Role.NONE) return "invalid";
                int stream = 0;
                if (role == Role.PRIMARY) {
                    if (!fields[13].equals("-")) return "invalid";
                } else {
                    stream = Integer.parseUnsignedInt(fields[13]);
                    if (stream == 0) return "invalid";
                }
                return offer(board, receiver, context, fields, role, stream);
            }
            if (board.bootProbe && fields[1].equals("ack-history") && fields.length == 4)
                return String.join(" ", acknowledged);
            if (board.bootProbe && fields[1].equals("collector-history") && fields.length == 4) {
                var probe = board.main.bus.dmrCollectorProbe;
                return probe == null ? "unavailable" : probe.history();
            }
            if (!board.bootProbe || fields.length < 5) return "invalid";
            int offset = Integer.parseInt(fields[4]);
            if (fields[1].equals("probe-binding") && fields.length == 5) {
                long address = BINDING_BASE + receiver.ordinal() * BINDING_STRIDE + offset;
                return offset >= 0 && offset < BINDING_STRIDE && (offset & 3) == 0
                    ? Long.toUnsignedString(board.main.bus.readScalar(address, 4)) : "invalid";
            }
            if (offset < 0 || offset >= STRIDE || (offset & 3) != 0) return "invalid";
            long address = BASE + receiver.ordinal() * STRIDE + offset;
            if (fields[1].equals("probe-read") && fields.length == 5)
                return Long.toUnsignedString(board.main.bus.readScalar(address, 4));
            if (fields[1].equals("probe-write") && fields.length == 6) {
                board.main.bus.writeScalar(address, 4, Integer.toUnsignedLong(Integer.parseUnsignedInt(fields[5])));
                return "ok";
            }
            return "invalid";
        }
    }

    static class DmrCollectorProbe {
        private final long returnPc, collectorAddress, packetAddress;
        private final ArrayDeque<String> records = new ArrayDeque<>();
        private Receiver receiver;
        private int burst;

        DmrCollectorProbe(String setting) {
            String[] values = setting.split(",");
            if (values.length != 3)
                throw new IllegalArgumentException("DMR collector probe requires return PC, collector and packet addresses");
            returnPc = Long.decode(values[0]);
            collectorAddress = Long.decode(values[1]);
            packetAddress = Long.decode(values[2]);
        }

        void consume(Receiver owner, int id) {
            receiver = owner;
            burst = id;
        }

        void instruction(Bus bus, long pc) {
            if (pc != returnPc || receiver == null) return;
            if (records.size() == 128) records.removeFirst();
            records.addLast(receiver + ":" + Integer.toUnsignedString(burst)
                + ":" + bus.raw(collectorAddress)
                + ":" + (bus.cpu.reg("er0") & 0xff)
                + ":" + bus.readWord(packetAddress + 8, 4)
                + ":" + bus.readWord(packetAddress + 4, 4)
                + ":" + bus.raw(packetAddress + 21)
                + ":" + bus.raw(packetAddress + 32));
            receiver = null;
        }

        String history() {
            return String.join(" ", records);
        }
    }

    static class ReceiveAccessory {
        private final short[][] sources = { tone(800), tone(1200) };
        final ReceiveVoice voice = "1".equals(System.getenv("FT3DR_SIM_DMR_VOICE_PCM")) ? new ReceiveVoice() : null;
        boolean connected;
        boolean monitor;
        int sampleOffset;
        final int[] statusReads = new int[3];
        int statusWrites;

        void connect() {
            if (!connected) sampleOffset = 0;
            connected = true;
        }

        void disconnect() {
            connected = false;
            monitor = false;
        }

        int audioMask(Board board) {
            return connected ? receiveMask(board) : 0;
        }

        private int receiveMask(Board board) {
            int mask = board.receiverAudio();
            if (board.widebandPcm && board.wideband != null && board.receiveAudioGate()
                && !board.main.sleeping && !board.keys.contains(Key.PTT)) {
                mask |= board.wideband.pcmPlaybackMask() & board.audioEligibility;
            }
            return mask;
        }

        String sample(Board board) {
            return sample(board, false);
        }

        String sample(Board board, boolean speaker) {
            boolean available = speaker || connected;
            int mask = available ? receiveMask(board) : 0;
            var pcm = ByteBuffer.allocate(320).order(ByteOrder.LITTLE_ENDIAN);
            for (int index = 0; index < 160; index++) {
                int a = sources[0][(sampleOffset + index) % sources[0].length];
                int b = sources[1][(sampleOffset + index) % sources[1].length];
                if (available && voice != null) {
                    a = voice.next(board, 0, a);
                    b = voice.next(board, 1, b);
                }
                if ((mask & 1) == 0) a = 0;
                if ((mask & 2) == 0) b = 0;
                if (board.widebandPcm && board.wideband != null) {
                    if ((mask & 1) != 0) a = board.wideband.mixSample(0, a);
                    if ((mask & 2) != 0) b = board.wideband.mixSample(1, b);
                }
                if (board.receiveGain != null) {
                    a = board.receiveGain.scale(0, a);
                    b = board.receiveGain.scale(1, b);
                }
                pcm.putShort((short) Math.clamp((long) a + b, Short.MIN_VALUE, Short.MAX_VALUE));
            }
            if (available) sampleOffset = (sampleOffset + 160) % 8000;
            return mask + " " + java.util.HexFormat.of().formatHex(pcm.array());
        }

        boolean load(Receiver receiver, Path path) throws IOException {
            if (!Files.isRegularFile(path, java.nio.file.LinkOption.NOFOLLOW_LINKS) || Files.size(path) != 16000)
                return false;
            byte[] pcm;
            try (var input = Files.newInputStream(path)) {
                pcm = input.readNBytes(16001);
            }
            if (pcm.length != 16000) return false;
            var samples = new short[8000];
            ByteBuffer.wrap(pcm).order(ByteOrder.LITTLE_ENDIAN).asShortBuffer().get(samples);
            sources[receiver.ordinal()] = samples;
            return true;
        }

        private static short[] tone(int hz) {
            short[] samples = new short[160];
            for (int index = 0; index < samples.length; index++) {
                samples[index] = (short) Math.round(3000 * Math.sin(2 * Math.PI * hz * index / 8000.0));
            }
            return samples;
        }
    }

    static class Board {
        int supplySample;
        final EnumSet<Key> keys = EnumSet.noneOf(Key.class);
        final ArrayDeque<Integer> toMain = new ArrayDeque<>();
        final ArrayDeque<Integer> toSub = new ArrayDeque<>();
        final LinkedHashSet<KeySample> keySamples = new LinkedHashSet<>();
        final ArrayDeque<EncoderTurn> encoderTurns = new ArrayDeque<>();
        final EnumSet<Encoder> encoderClockHigh = EnumSet.noneOf(Encoder.class);
        int encoderDriveMask;
        int encoderData;
        long encoderInterrupts;
        long nextEncoderAt;
        final Tft display = new Tft();
        final Eeprom eeprom = new Eeprom();
        final BluetoothModule bluetooth = new BluetoothModule();
        final EnumMap<Receiver, DetectorInput> detectors = new EnumMap<>(Receiver.class);
        final String receiveMode = System.getenv("FT3DR_RX_TUNING");
        final boolean console = "console".equals(receiveMode);
        final Ak1574Bus receivePll = console || "pll".equals(receiveMode) ? new Ak1574Bus() : null;
        final ConsolePackets consolePackets = console ? new ConsolePackets() : null;
        final RadioFoundryScan foundryScan;
        final RadioFoundryPacket foundryPacket;
        final RadioFoundryDmr foundryDmr;
        final GuestBluetoothSessions guestBluetooth = console && "1".equals(System.getenv("FT3DR_SIM_GUEST_BLUETOOTH"))
            ? new GuestBluetoothSessions(!"0".equals(System.getenv("FT3DR_SIM_BT_MEMORY_BANK")),
                "1".equals(System.getenv("FT3DR_SIM_BT_READ_80"))) : null;
        final ReceiveTonePins receiveTonePins = console && "1".equals(System.getenv("FT3DR_SIM_TONE_PINS"))
            ? new ReceiveTonePins() : null;
        final ReceiveAccessory rxAccessory = console && "1".equals(System.getenv("FT3DR_SIM_RX_ACCESSORY"))
            ? new ReceiveAccessory() : null;
        final DmrCallAdmission dmrCallAdmission = rxAccessory != null && rxAccessory.voice != null
            && "1".equals(System.getenv("FT3DR_SIM_DMR_CALL_ADMISSION"))
            ? new DmrCallAdmission(rxAccessory.voice) : null;
        final EnumMap<Receiver, Map<Integer, DetectorInput>> fixtureSignals = new EnumMap<>(Receiver.class);
        final ArrayDeque<TouchPoint> touchTaps = new ArrayDeque<>();
        final ArrayDeque<long[]> audioRouteEvents = console
            && "1".equals(System.getenv("FT3DR_SIM_AUDIO_ROUTE_TIMING")) ? new ArrayDeque<>() : null;
        final boolean touchContactEnabled = console && "1".equals(System.getenv("FT3DR_SIM_TOUCH_CONTACT"));
        final boolean releaseSampledContact = touchContactEnabled
            && !"0".equals(System.getenv("FT3DR_SIM_FAST_TOUCH_RELEASE"));
        final TouchLatency touchLatency = touchContactEnabled && "1".equals(System.getenv("FT3DR_SIM_TRACE_TOUCH_LATENCY"))
            ? new TouchLatency() : null;
        int touchContactSequence;
        boolean touchContactSampled;
        boolean touchContactAwaitingOpen;
        boolean touchContactCancelled;
        long deliveredTaps;
        long lockReads;
        long pinLockReads;
        long invalidPinLockReads;
        int lastPinLockSample = -1;
        int audioEligibility;
        long audioAClosed;
        long audioBClosed;
        boolean usesAudioEligibility;
        final boolean receiveTuning = receivePll != null || "1".equals(receiveMode);
        final int[] receiveFrequency = new int[Receiver.values().length];
        final long[] receiveTunes = new long[Receiver.values().length];
        final Beeper beeper = new Beeper();
        long detectorConversions;
        TouchPoint touch;
        long touchScans;
        Cpu main;
        Cpu sub;
        long mainTx;
        long subTx;
        boolean powerPending;
        long powerInterrupts;
        long mainSerialInterrupts;
        long subSerialInterrupts;
        long subTxEndInterrupts;
        long timerInterrupts;
        final long[] subTimerInterrupts = new long[6];
        long mainTimerInterrupts;
        long mainDmaBytes;
        long dmaWords;
        final List<Integer> mainSerialPrefix = new ArrayList<>();
        final List<Integer> subSerialPrefix = new ArrayList<>();
        final MainRuntimeSerial runtimeSerial = "1".equals(System.getenv("FT3DR_SIM_RUNTIME_SCI4")) ? new MainRuntimeSerial() : null;
        final ArrayDeque<long[]> decDrops = console && "1".equals(System.getenv("FT3DR_SIM_DEC_DROP_TRACE"))
            ? new ArrayDeque<>() : null;
        final boolean correlateDecSci4 = "1".equals(System.getenv("FT3DR_SIM_SCI4_DEC_CORRELATION"));
        final boolean traceDecDropDepth = "1".equals(System.getenv("FT3DR_SIM_DEC_DROP_DEPTH"));
        final ArrayDeque<long[]> decActivityDrops = decDrops != null
            && "1".equals(System.getenv("FT3DR_SIM_DEC_ACTIVITY_TIMING")) ? new ArrayDeque<>() : null;
        final List<long[]> unfinishedDecActivities = new ArrayList<>();
        int observedDecActivity, priorDecActivity;
        long decActivityStart, priorDecActivityStart;
        long completedDecDrainStart = -1, completedDecDrainEnd = -1;
        int decDropSequence;

        void observeDecActivity(int activity) {
            if (activity == observedDecActivity) return;
            for (long[] report : unfinishedDecActivities) report[3] = main.steps;
            unfinishedDecActivities.clear();
            if (observedDecActivity == 18) {
                completedDecDrainStart = decActivityStart;
                completedDecDrainEnd = main.steps;
            }
            priorDecActivity = observedDecActivity;
            priorDecActivityStart = decActivityStart;
            observedDecActivity = activity;
            decActivityStart = main.steps;
        }

        void observeDecDrop(Bus bus) {
            int sequence = (int) bus.readWord(0xfeeb20, 2);
            if (sequence == decDropSequence) return;
            decDropSequence = sequence;
            if (sequence == 0 && decDrops.isEmpty()) return;
            long entry = 0xfeeb24L + 4L * ((sequence - 1) & 15);
            if (decDrops.size() == 128) decDrops.removeFirst();
            int ticks = (int) bus.readWord(entry, 2);
            int activity = bus.raw(entry + 2), pins = bus.raw(entry + 3) & 48;
            if (correlateDecSci4 && runtimeSerial != null) {
                if (traceDecDropDepth) {
                    int depth = (bus.raw(0xfef405) - bus.raw(0xfef404)) & 255;
                    decDrops.add(new long[]{main.steps, sequence, ticks, activity, pins, runtimeSerial.received,
                        runtimeSerial.transmitted, runtimeSerial.dropped, depth});
                } else {
                    decDrops.add(new long[]{main.steps, sequence, ticks, activity, pins,
                        runtimeSerial.received, runtimeSerial.transmitted, runtimeSerial.dropped});
                }
            } else {
                decDrops.add(new long[]{main.steps, sequence, ticks, activity, pins});
            }
            if (decActivityDrops != null) {
                int depth = (bus.raw(0xfef405) - bus.raw(0xfef404)) & 255;
                if (decActivityDrops.size() == 128) decActivityDrops.removeFirst();
                long[] report = {main.steps, activity, decActivityStart, -1,
                    priorDecActivity, priorDecActivityStart, depth, completedDecDrainStart, completedDecDrainEnd};
                decActivityDrops.add(report);
                unfinishedDecActivities.add(report);
            }
        }

        final RadioAudioTrace radioAudioTrace = console && "1".equals(System.getenv("FT3DR_SIM_RF_AUDIO_TRACE"))
            ? new RadioAudioTrace() : null;
        final SimulatedPtt simulatedPtt = console && "1".equals(System.getenv("FT3DR_SIM_PTT_LIFECYCLE"))
            ? new SimulatedPtt() : null;
        final BroadcastTuner broadcast = "1".equals(System.getenv("FT3DR_SIM_BROADCAST_GPIO"))
            ? new BroadcastTuner() : null;
        final WidebandReceive wideband = "1".equals(System.getenv("FT3DR_SIM_WIDEBAND")) ? new WidebandReceive() : null;
        final ReceiveGainDac receiveGain = console && "1".equals(System.getenv("FT3DR_SIM_RX_GAIN"))
            ? new ReceiveGainDac() : null;
        final boolean widebandPcm = "1".equals(System.getenv("FT3DR_SIM_WIDEBAND_PCM"));
        final boolean widebandTrace = "1".equals(System.getenv("FT3DR_SIM_WIDEBAND_TRACE"));
        final SatelliteTrackingInput satelliteTracking = "1".equals(System.getenv("FT3DR_SIM_SAT_TRACKING"))
            ? new SatelliteTrackingInput() : null;
        final SatelliteReplayProbe satelliteReplay = "1".equals(System.getenv("FT3DR_SIM_SAT_REPLAY"))
            ? new SatelliteReplayProbe() : null;
        XombeBootProbe xombeBootProbe;
        SubPcmTrace subPcmTrace;
        final boolean bootProbe = "1".equals(System.getenv("FT3DR_SIM_BOOT_PROBE"));
        final boolean dmrPacketInbox = "1".equals(System.getenv("FT3DR_SIM_DMR_PACKET_INBOX"));
        final DmrNativeBurstInput nativeDmrBurst = "1".equals(System.getenv("FT3DR_SIM_DMR_NATIVE_BURST"))
            ? new DmrNativeBurstInput() : null;
        final List<String> bootSerial = new ArrayList<>();
        final List<String> receiveTuneSequence = new ArrayList<>();
        int bootReplyToDrop = switch (System.getenv().getOrDefault("FT3DR_SIM_DROP_BOOT_REPLY", "")) {
            case "a6" -> 0xa6;
            case "9c" -> 0x9c;
            default -> -1;
        };

        Board(int supplySample) {
            this.supplySample = supplySample;
            String library = System.getenv("FT3DR_RADIOFOUNDRY_SCAN");
            foundryScan = console && library != null && !library.isBlank() ? new RadioFoundryScan(library) : null;
            String packetLibrary = System.getenv("FT3DR_RADIOFOUNDRY_PACKET");
            foundryPacket = console && packetLibrary != null && !packetLibrary.isBlank()
                ? new RadioFoundryPacket(packetLibrary) : null;
            String dmrLibrary = System.getenv("FT3DR_RADIOFOUNDRY_DMR");
            foundryDmr = console && dmrLibrary != null && !dmrLibrary.isBlank()
                ? new RadioFoundryDmr(dmrLibrary) : null;
            if (console) {
                for (Receiver receiver : Receiver.values()) fixtureSignals.put(receiver, new HashMap<>());
            }
        }

        int lockMask() {
            int mask = 0;
            for (Receiver receiver : Receiver.values()) {
                if (receivePll.chips[receiver.ordinal()].locked(main.steps)) mask |= 1 << receiver.ordinal();
            }
            return mask;
        }

        long lastTouchDeliveryStep;

        int takeTap() {
            TouchPoint tap = touchTaps.poll();
            if (tap == null) return 0;
            deliveredTaps++;
            lastTouchDeliveryStep = main.steps;
            return 0x80000000 | tap.x() << 16 | tap.y();
        }

        int touchContact() {
            int sequence = (touchContactSequence & 63) << 25;
            return touch == null ? sequence | (touchContactCancelled ? 0x8000 : 0) :
                sequence | 0x80000000 | touch.x() << 16 | touch.y();
        }

        int readTouchContact() {
            if (!touchContactEnabled) return 0;
            if (touch != null) touchContactSampled = true;
            else touchContactAwaitingOpen = false;
            if (touchLatency != null) touchLatency.guestRead(this);
            return touchContact();
        }

        int frequency(Receiver receiver) {
            return receiveFrequency[receiver.ordinal()];
        }

        void tune(Receiver receiver, long hz) {
            if (hz != 0 && !(receivePll != null ? supportedPllFrequency(hz) : supportedReceiveFrequency(hz))) return;
            int index = receiver.ordinal();
            if (receiveFrequency[index] == hz) return;
            if (foundryDmr != null) foundryDmr.invalidate(receiver);
            if (dmrCallAdmission != null) dmrCallAdmission.retire(this, receiver);
            if (rxAccessory != null && rxAccessory.voice != null) rxAccessory.voice.invalidate(receiver);
            if (receiveTonePins != null) receiveTonePins.invalidate(receiver);
            receiveFrequency[index] = (int) hz;
            receiveTunes[index]++;
            if (bootProbe && receiveTuneSequence.size() < 64) receiveTuneSequence.add(receiver + ":" + hz);
        }

        DetectorInput receivedSignal(Receiver receiver) {
            DetectorInput signal = detectors.get(receiver);
            if (signal != null && (signal.frequencyHz() == 0 || frequency(receiver) == signal.frequencyHz())) {
                return signal;
            }
            return console ? fixtureSignals.get(receiver).get(frequency(receiver)) : null;
        }

        int adcSample(int channel) {
            if (channel == 0) return supplySample;
            if (channel < 2 || channel > 5) return 0;
            // FT3DR control board Q2030: AN2/AN3 are A noise/RSSI, AN4/AN5 are B noise/RSSI.
            DetectorInput input = receivedSignal(channel < 4 ? Receiver.A : Receiver.B);
            if (input == null) return 0;
            detectorConversions++;
            eeprom.detectorService(main.steps);
            return ((channel & 1) == 0 ? input.noise() : input.rssi()) << 8;
        }

        boolean receiveAudioGate() {
            // The tuned profile uses PADR (PA2/AF_CNT). Untuned images retain the earlier simulator alias.
            return (main.bus.raw(receiveTuning ? 0xffff59 : 0xffff5a) & 4) != 0;
        }

        int receiverAudio() {
            if (main.sleeping || keys.contains(Key.PTT) || !receiveAudioGate()) return 0;
            int inputs = 0;
            for (Receiver band : Receiver.values()) {
                DetectorInput signal = receivedSignal(band);
                if (signal != null && signal.rssi() > 0) inputs |= 1 << band.ordinal();
            }
            if (!console) return inputs;
            return inputs & lockMask() & (usesAudioEligibility ? audioEligibility : 3);
        }

        void key(Key key, boolean down) {
            if (key == Key.PTT && simulatedPtt != null) simulatedPtt.key(down, main.steps);
            if (down && keys.add(key) && key == Key.POWER) {
                // While running, MAIN polls PF6. Only arm the wake IRQ when firmware enabled it at the edge.
                powerPending = (main.bus.readWord(0xffff34, 2) & 8) != 0;
            }
            if (!down) keys.remove(key);
        }

        int gpio(long address, int port) {
            for (Key key : keys) {
                if (key.address == address) {
                    if (key == Key.POWER) port |= key.mask;
                    else port &= ~key.mask;
                    if (keySamples.size() < 256) {
                        keySamples.add(new KeySample(key, main.pc(), address, port));
                    }
                }
            }
            if (rxAccessory != null && rxAccessory.monitor && address == Key.MONI.address) {
                port &= ~Key.MONI.mask;
            }
            return port;
        }

        void summarize(StringBuilder out) {
            if (receivePll != null) receivePll.summarize(out);
            if (simulatedPtt != null) out.append("Simulated PTT history: ")
                .append(String.join(" ", simulatedPtt.evidence)).append('\n');
            out.append(String.format("Board serial MAIN→SUB=%d SUB→MAIN=%d, IRQs power=%d SCI6=%d SCI0=%d%n",
                mainTx, subTx, powerInterrupts, mainSerialInterrupts, subSerialInterrupts));
            out.append(String.format("SUB TPU interrupts=%d LCD startup state=%d%n", timerInterrupts,
                sub.bus.raw(0x8c4c)));
            out.append("SUB TPU interrupts by channel: ").append(Arrays.toString(subTimerInterrupts)).append('\n');
            out.append(String.format("MAIN timer interrupts=%d EEPROM reads=%d writes=%d LCD DMA words=%d%n",
                mainTimerInterrupts, eeprom.reads, eeprom.writes, dmaWords));
            eeprom.summarize(out, main.steps);
            out.append(String.format("MAIN SCI6 DMA bytes=%d%n", mainDmaBytes));
            out.append(String.format("SUB SCI0 transmit-end interrupts=%d%n", subTxEndInterrupts));
            out.append(String.format("SUB ADC conversions during touch=%d%n", touchScans));
            if (touchScans > 0) {
                out.append(String.format("SUB stock touch coordinates x=%d y=%d%n",
                    sub.bus.readWord(0x124ea, 2), sub.bus.readWord(0x124ec, 2)));
            }
            out.append(String.format("BTM770P SCI3 module→SUB=%d SUB→module=%d initialized=%b%n",
                bluetooth.received, bluetooth.written, sub.bus.raw(0x122ad) == 2));
            out.append("BTM770P host UART text: ").append(bluetooth.commands.toString(StandardCharsets.US_ASCII)
                .replace("\r", "\\r").replace("\n", "\\n")).append('\n');
            if (bluetooth.scanRequests > 0) {
                out.append(String.format("BTM770P discovery requests=%d SUB records=%d acknowledgement=%s%n",
                    bluetooth.scanRequests, sub.bus.raw(0x10659), bluetooth.scanAcknowledgement));
            }
            if (detectorConversions > 0) {
                out.append("MAIN RF detector conversions=").append(detectorConversions).append('\n');
            }
            out.append("MAIN SCI6 prefix: ").append(java.util.HexFormat.ofDelimiter(" ")
                .formatHex(serialBytes(mainSerialPrefix))).append('\n');
            out.append("SUB SCI0 prefix: ").append(java.util.HexFormat.ofDelimiter(" ")
                .formatHex(serialBytes(subSerialPrefix))).append('\n');
            if (bootProbe) out.append("Boot UART: ").append(String.join(" ", bootSerial)).append('\n');
            if (!receiveTuneSequence.isEmpty()) {
                out.append("Receive tune sequence: ").append(String.join(" ", receiveTuneSequence)).append('\n');
            }
            out.append(String.format("Receive audio gate=%b routes=%d%n", receiveAudioGate(), receiverAudio()));
            for (KeySample sample : keySamples) {
                out.append(String.format("%s at MAIN %08x read %06x=%02x%n",
                    sample.key(), sample.pc(), sample.address(), sample.port()));
            }
        }

        byte[] serialBytes(List<Integer> prefix) {
            byte[] bytes = new byte[prefix.size()];
            for (int i = 0; i < bytes.length; i++) bytes[i] = prefix.get(i).byteValue();
            return bytes;
        }

        void transmit(Chip chip, int value) {
            eeprom.serialService(chip == Chip.MAIN);
            boolean dropBootReply = bootProbe && chip == Chip.SUB && value == bootReplyToDrop;
            if (bootProbe && bootSerial.size() < 12) {
                bootSerial.add(String.format("%s:%02x%s", chip, value, dropBootReply ? "(dropped)" : ""));
            }
            if (dropBootReply) bootReplyToDrop = -1;
            if (chip == Chip.MAIN) {
                mainTx++;
                if (subPcmTrace != null) subPcmTrace.observeMainByte(this, value);
                if (consolePackets != null) {
                    value = consolePackets.fromMain(value, main.steps, display.writes);
                    if (satelliteReplay != null && consolePackets.nibble > 0) satelliteReplay.viewByte(this);
                }
                if (foundryPacket != null) foundryPacket.mainByte(value);
                if (mainSerialPrefix.size() < 48) mainSerialPrefix.add(value);
                toSub.add(value);
            } else {
                subTx++;
                if (dropBootReply) return;
                if (foundryPacket != null && foundryPacket.dropSubByte(value)) return;
                if (subPcmTrace != null) {
                    subPcmTrace.observeSubByte(this, value);
                    if (subPcmTrace.returnLoss != null && subPcmTrace.returnLoss.shouldDrop(this)) return;
                } else if (consolePackets != null) {
                    int previousAcks = consolePackets.nativeAcks;
                    if (consolePackets.fromSub(value, main.steps, display.writes)) return;
                    if (satelliteReplay != null && consolePackets.nativeAcks != previousAcks) satelliteReplay.viewReply(this);
                }
                if (subSerialPrefix.size() < 48) subSerialPrefix.add(value);
                toMain.add(value);
            }
        }
    }

    static class BluetoothModule {
        final ArrayDeque<Integer> toSub = new ArrayDeque<>();
        final ByteArrayOutputStream commands = new ByteArrayOutputStream();
        final ByteArrayOutputStream line = new ByteArrayOutputStream();
        boolean released;
        boolean greeted;
        int scanRequests;
        String scanAcknowledgement = "";
        long txReadyAt;
        long received;
        long written;

        void pinsChanged(boolean powered, boolean resetReleased) {
            boolean ready = powered && resetReleased;
            if (!ready) {
                toSub.clear();
                txReadyAt = 0;
                greeted = false;
                line.reset();
            } else if (!released) {
                // The stock startup parser accepts HELL followed by O or a version digit.
                queue("HELLO\r\n");
            }
            released = ready;
        }

        void tx(int value, long steps) {
            txReadyAt = steps + 256;
            written++;
            if (commands.size() < 1024) commands.write(value);
            if (value == '\n') {
                String command = line.toString(StandardCharsets.US_ASCII).stripTrailing();
                line.reset();
                if (command.equals("HELLO")) greeted = true;
                if (greeted && command.equals("SCAN=1")) {
                    scanRequests++;
                    queue("FIND=02000000F301,Bench Headset,-40\r\n");
                }
                if (scanRequests > 0 && command.matches("FIND=[0-9A-Fa-f]{4}")) scanAcknowledgement = command;
            } else if (line.size() < 128) {
                line.write(value);
            }
        }

        private void queue(String response) {
            for (byte value : response.getBytes(StandardCharsets.US_ASCII)) toSub.add((int) value);
        }
    }

    static class Eeprom {
        enum Phase { IDLE, COMMAND, HIGH, LOW, WRITE, READ }

        final byte[] bytes = new byte[0x20000];
        Phase phase = Phase.IDLE;
        Phase next = Phase.IDLE;
        boolean lastClock = true;
        boolean lastData = true;
        boolean deviceLow;
        int bit;
        int value;
        int pointer;
        long reads;
        long writes;
        long savedWrites;
        private final List<String> evidence = "1".equals(System.getenv("FT3DR_SIM_EEPROM_TRACE"))
            ? new ArrayList<>() : null;
        private long rejectWriteAfter = "1".equals(System.getenv("FT3DR_SIM_EEPROM_REJECT_WRITE"))
            ? 0 : Long.parseLong(System.getenv().getOrDefault("FT3DR_SIM_EEPROM_REJECT_AFTER", "-1"));
        private int rejectReadPointer = -1, rejectReadCount, confirmationFaults;
        private int channelMarkerFaults = -1;
        private int precommitReadSlot = -1, precommitReadNacks;
        private final StringBuilder journalWire = "1".equals(System.getenv("FT3DR_SIM_EEPROM_WIRE"))
            ? new StringBuilder() : null;
        private final Map<Long, Integer> readClockHigh = new java.util.TreeMap<>();
        private final Map<Long, Integer> readClockLow = new java.util.TreeMap<>();
        private long clockEdge;
        private boolean holdChannelConfirmation;
        private int heldChannelPointer = -1;
        private int noteConfirmSlot = -1, noteConfirmFaults;
        private int stopOnInvalidate = -1;
        private int dmrPolicyNackAddress = -1;
        private int rejectedReads;
        private boolean stopRequested;

        String fault(String[] fields) {
            if (evidence == null) return "unavailable";
            if (fields[1].equals("status") && fields.length == 3)
                return rejectedReads + " " + rejectReadCount + " " + confirmationFaults;
            if (fields[1].equals("confirm-nack") && fields.length == 4 && fields[3].matches("[1-8]")) {
                confirmationFaults = Integer.parseInt(fields[3]);
                return "ok";
            }
            if (fields[1].equals("notes-confirm-nack") && fields.length == 5
                && fields[3].matches("[1-9]|[1-7][0-9]|80") && fields[4].matches("[1-8]")) {
                noteConfirmSlot = Integer.parseInt(fields[3]) - 1;
                noteConfirmFaults = Integer.parseInt(fields[4]);
                return "ok";
            }
            if (fields[1].equals("channel-confirm") && fields.length == 4) {
                return switch (fields[3]) {
                    case "hold" -> {
                        holdChannelConfirmation = true;
                        heldChannelPointer = -1;
                        yield "ok";
                    }
                    case "release" -> {
                        holdChannelConfirmation = false;
                        heldChannelPointer = -1;
                        yield "ok";
                    }
                    case "status" -> heldChannelPointer >= 0 ? "waiting" :
                        holdChannelConfirmation ? "armed" : "idle";
                    default -> "invalid";
                };
            }
            if (fields[1].equals("channel-marker-nack") && fields.length == 4 && fields[3].matches("[0-8]")) {
                channelMarkerFaults = Integer.parseInt(fields[3]);
                return "ok";
            }
            if (fields[1].equals("read-nack") && fields.length == 5 && fields[3].matches("[0-9a-f]{5}")
                && fields[4].matches("[1-8]")) {
                int address = Integer.parseInt(fields[3], 16);
                boolean notesChunk = address >= 0x1b000 && address < 0x1d800 && (address & 7) == 0;
                if (notesChunk || fields[3].matches("1d[89]00")) {
                    rejectReadPointer = address;
                    rejectReadCount = Integer.parseInt(fields[4]);
                    return "ok";
                }
            }
            if (fields[1].equals("channel-precommit-nack") && fields.length == 5
                && fields[3].matches("1e[06]00") && fields[4].matches("[1-8]")) {
                precommitReadSlot = Integer.parseInt(fields[3], 16);
                precommitReadNacks = Integer.parseInt(fields[4]);
                return "ok";
            }
            if (fields[1].equals("dmr-policy-body-nack") && fields.length == 4
                && fields[3].matches("[0-9a-f]{5}")) {
                int address = Integer.parseInt(fields[3], 16);
                if ((address > 0x1ec00 && address < 0x1f400) ||
                    (address > 0x1f400 && address < 0x1fc00)) {
                    dmrPolicyNackAddress = address;
                    return "ok";
                }
            }
            if (fields[1].equals("stop-on-invalidate") && fields.length == 4
                && fields[3].matches("[0-9a-f]{5}")) {
                int address = Integer.parseInt(fields[3], 16);
                boolean notes = address >= 0x1b000 && address < 0x1d800 && (address & 63) == 0;
                if (notes || fields[3].matches("1d[89]00|1e[06c]00|1f400")) {
                    stopOnInvalidate = address;
                    return "ok";
                }
            }
            return "invalid";
        }
        private int otherPortBits;
        private long otherPortChanges;
        private long steps;
        private long journalStart = -1;
        private long journalEnd = -1;
        private long lastDetector;
        private long maxDetectorGap;
        private long detectorDuringSave;
        private long mainSerialDuringSave;
        private long subSerialDuringSave;
        private int transaction;
        private final boolean traceDecQueue = "1".equals(System.getenv("FT3DR_SIM_EEPROM_DEC_QUEUE"));
        private final boolean traceAuxQueue = "1".equals(System.getenv("FT3DR_SIM_AUX_EEPROM_TRACE"));
        private final List<String> channelQueueEvidence = "1".equals(System.getenv("FT3DR_SIM_CHANNEL_EEPROM_TRACE"))
            ? new ArrayList<>() : null;
        private long transferStarted;
        private int transferQueue, lastAuxTransaction = -1, lastChannelTransaction = -1;
        private int maximumDecQueued;
        private long queuedTotal, queuedSamples;
        private final Map<Integer, int[]> journalTransfers = new LinkedHashMap<>();

        Eeprom() {
            Arrays.fill(bytes, (byte) 0xff);
        }

        void load(Path path) throws IOException {
            if (!Files.exists(path)) return;
            byte[] saved = Files.readAllBytes(path);
            if (saved.length != bytes.length) {
                throw new IOException("FT3DR EEPROM image must be " + bytes.length + " bytes: " + path);
            }
            System.arraycopy(saved, 0, bytes, 0, bytes.length);
        }

        void save(Path path) throws IOException {
            if (writes == savedWrites) return;
            Path temporary = Files.createTempFile(path.toAbsolutePath().getParent(), ".ft3dr-eeprom-", ".tmp");
            try {
                Files.write(temporary, bytes);
                Files.move(temporary, path, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
                savedWrites = writes;
            } finally {
                Files.deleteIfExists(temporary);
            }
        }

        void tick(int pins, int direction) {
            tick(pins, direction, 0, null);
        }

        void tick(int pins, int direction, long step, Bus bus) {
            steps = step;
            if (evidence != null) {
                int other = (pins & 0xfc) | ((direction & 0xfc) << 8);
                if (other != otherPortBits) otherPortChanges++;
                otherPortBits = other;
            }
            boolean clock = (direction & 2) == 0 || (pins & 2) != 0;
            boolean data = (direction & 1) == 0 || (pins & 1) != 0;
            boolean journal = journalWire != null && journalStart >= 0 && journalEnd < 0;
            if (journal && clock != lastClock && phase == Phase.READ && bit > 0 && bit < 9) {
                (clock ? readClockLow : readClockHigh).merge(steps - clockEdge, 1, Integer::sum);
            }
            if (journalWire != null && clock != lastClock) clockEdge = steps;
            if (clock && lastClock && data != lastData && !deviceLow) {
                if (journal) journalWire.append(data ? 'P' : 'S');
                if (!data && phase == Phase.IDLE && (traceAuxQueue || channelQueueEvidence != null) && bus != null) {
                    transferStarted = steps;
                    transferQueue = (bus.raw(0xfef405) - bus.raw(0xfef404)) & 255;
                }
                phase = data ? Phase.IDLE : Phase.COMMAND;
                if (!data) transaction++;
                bit = value = 0;
            } else if (clock && !lastClock && phase != Phase.IDLE) {
                if (bit < 8) {
                    if (phase != Phase.READ) value = value << 1 | (data ? 1 : 0);
                    bit++;
                    if (bit == 8 && phase != Phase.READ) receive();
                } else {
                    if (phase == Phase.READ) {
                        if (journal) journalWire.append(data ? 'N' : 'A');
                        observe("read", bytes[pointer] & 0xff);
                        reads++;
                        pointer = (pointer & 0x10000) | ((pointer + 1) & 0xffff);
                        next = data ? Phase.IDLE : Phase.READ;
                    }
                    bit = 9;
                }
            } else if (!clock && lastClock && phase != Phase.IDLE) {
                if (bit == 9) {
                    phase = next;
                    bit = value = 0;
                }
                deviceLow = phase == Phase.READ ? bit < 8 && ((bytes[pointer] >>> (7 - bit)) & 1) == 0
                    : phase != Phase.IDLE && bit == 8 && next != Phase.IDLE;
            }
            lastClock = clock;
            lastData = data;
        }

        void receive() {
            switch (phase) {
                case COMMAND -> {
                    next = Phase.IDLE;
                    if ((value & 0xfc) == 0xa0) {
                        pointer = (pointer & 0xffff) | ((value & 2) << 15);
                        if ((value & 1) == 1 && (pointer == heldChannelPointer ||
                            (pointer == rejectReadPointer && rejectReadCount > 0))) {
                            if (pointer != heldChannelPointer) rejectReadCount--;
                            rejectedReads++;
                            observe("rejected-read", value);
                            return;
                        }
                        next = (value & 1) == 0 ? Phase.HIGH : Phase.READ;
                    }
                }
                case HIGH -> {
                    pointer = (pointer & 0x10000) | (value << 8);
                    next = Phase.LOW;
                }
                case LOW -> {
                    pointer |= value;
                    next = Phase.WRITE;
                }
                case WRITE -> {
                    if (pointer == dmrPolicyNackAddress) {
                        dmrPolicyNackAddress = -1;
                        observe("rejected", value);
                        next = Phase.IDLE;
                        return;
                    }
                    if (writes == rejectWriteAfter) {
                        rejectWriteAfter = -1;
                        observe("rejected", value);
                        next = Phase.IDLE;
                        return;
                    }
                    observe("write", value);
                    bytes[pointer] = (byte) value;
                    if ((pointer == 0x1d800 || pointer == 0x1d900) && value == 0xa5 && confirmationFaults > 0) {
                        rejectReadPointer = pointer;
                        rejectReadCount = confirmationFaults;
                        confirmationFaults = 0;
                    }
                    if (noteConfirmSlot >= 0 && value == 0x4e &&
                        (pointer == 0x1b000 + 64 * noteConfirmSlot || pointer == 0x1c400 + 64 * noteConfirmSlot)) {
                        rejectReadPointer = pointer;
                        rejectReadCount = noteConfirmFaults;
                        noteConfirmSlot = -1;
                    }
                    if (pointer == precommitReadSlot && value == 0) {
                        rejectReadPointer = pointer;
                        rejectReadCount = precommitReadNacks;
                        precommitReadSlot = -1;
                    }
                    if (pointer == stopOnInvalidate && value == 0) {
                        stopOnInvalidate = -1;
                        stopRequested = true;
                    }
                    boolean channelMarker = (pointer == 0x1e000 || pointer == 0x1e600) && value == 0xa5;
                    if (channelMarker && holdChannelConfirmation) {
                        heldChannelPointer = pointer;
                        holdChannelConfirmation = false;
                    }
                    boolean hideMarkerAck = channelMarker && channelMarkerFaults >= 0;
                    if (hideMarkerAck) {
                        rejectReadPointer = pointer;
                        rejectReadCount = channelMarkerFaults;
                        channelMarkerFaults = -1;
                        observe("stored-without-ack", value);
                    }
                    pointer = (pointer & 0x1ff00) | ((pointer + 1) & 0xff);
                    writes++;
                    next = hideMarkerAck ? Phase.IDLE : Phase.WRITE;
                }
                default -> throw new IllegalStateException("I2C write in " + phase);
            }
        }

        private void observe(String operation, int value) {
            if (evidence == null) return;
            if (evidence.size() < 8192) {
                evidence.add(String.format("EEPROM %s %05x %02x", operation, pointer, value));
            }
            if (traceAuxQueue && transaction != lastAuxTransaction && pointer >= 0x1b000
                && pointer < 0x1da00 && (operation.equals("read") || operation.equals("write"))) {
                lastAuxTransaction = transaction;
                if (evidence.size() < 8192) {
                    evidence.add(String.format("EEPROM aux %s %05x step=%d dec_queue=%d",
                        operation, pointer, transferStarted, transferQueue));
                }
            }
            if (channelQueueEvidence != null && transaction != lastChannelTransaction
                && pointer >= 0x1e000 && pointer < 0x1eb17
                && (operation.equals("read") || operation.equals("write"))) {
                lastChannelTransaction = transaction;
                if (channelQueueEvidence.size() < 2048) {
                    channelQueueEvidence.add(String.format("EEPROM channel %s %05x step=%d dec_queue=%d",
                        operation, pointer, transferStarted, transferQueue));
                }
            }
            boolean marker = pointer == 0x1fe00 || pointer == 0x1ff00
                || pointer == 0x1e000 || pointer == 0x1e600;
            if (marker && operation.equals("write") && value == 0 && journalStart < 0) {
                journalStart = lastDetector = steps;
            }
            if (journalStart < 0 || journalEnd >= 0) return;
            if (operation.equals("read") || operation.equals("write")) {
                int[] counts = journalTransfers.computeIfAbsent(transaction, ignored -> new int[2]);
                counts[operation.equals("read") ? 0 : 1]++;
            }
            if (marker && operation.equals("write") && value == 0xa5) {
                journalEnd = steps;
                maxDetectorGap = Math.max(maxDetectorGap, journalEnd - lastDetector);
            }
        }

        void detectorService(long at) {
            if (journalStart < 0 || journalEnd >= 0) return;
            detectorDuringSave++;
            maxDetectorGap = Math.max(maxDetectorGap, at - lastDetector);
            lastDetector = at;
        }

        void serialService(boolean main) {
            if (journalStart < 0 || journalEnd >= 0) return;
            if (main) mainSerialDuringSave++;
            else subSerialDuringSave++;
        }

        void sampleDecQueue(Bus bus) {
            if (!traceDecQueue || journalStart < 0 || journalEnd >= 0) return;
            int queued = (bus.raw(0xfef405) - bus.raw(0xfef404)) & 255;
            maximumDecQueued = Math.max(maximumDecQueued, queued);
            queuedTotal += queued;
            queuedSamples++;
        }

        void summarize(StringBuilder out, long now) {
            if (evidence == null) return;
            out.append("EEPROM unrelated Port H changes=").append(otherPortChanges).append('\n');
            for (String line : evidence) out.append(line).append('\n');
            if (channelQueueEvidence != null) {
                for (String line : channelQueueEvidence) out.append(line).append('\n');
            }
            if (journalStart < 0) return;
            if (journalWire != null) {
                out.append("EEPROM journal wire ").append(journalWire).append('\n');
                out.append("EEPROM read clock high ").append(readClockHigh).append('\n');
                out.append("EEPROM read clock low ").append(readClockLow).append('\n');
            }
            long end = journalEnd >= 0 ? journalEnd : now;
            out.append(String.format("EEPROM service steps=%d detector=%d gap=%d main_serial=%d sub_serial=%d%n",
                end - journalStart, detectorDuringSave, Math.max(maxDetectorGap, end - lastDetector),
                mainSerialDuringSave, subSerialDuringSave));
            if (queuedSamples != 0) {
                out.append(String.format("EEPROM DEC backlog samples=%d max=%d total=%d%n",
                    queuedSamples, maximumDecQueued, queuedTotal));
            }
            for (var transfer : journalTransfers.entrySet()) {
                out.append(String.format("EEPROM transfer %d read=%d write=%d%n",
                    transfer.getKey(), transfer.getValue()[0], transfer.getValue()[1]));
            }
        }
    }

    // The 16-bit TFT bus uses conventional DCS commands and RGB565 pixel words.
    static class Tft {
        static final int WIDTH = 320;
        static final int HEIGHT = 240;
        final short[] pixels = new short[WIDTH * HEIGHT];
        final Map<Integer, Long> commands = new LinkedHashMap<>();
        final ArrayList<String> initialCommands = new ArrayList<>();
        final int[] parameter = new int[4];
        private final ArrayDeque<long[]> recentWindows = "1".equals(System.getenv("FT3DR_SIM_LCD_WINDOWS"))
            ? new ArrayDeque<>() : null;
        int command;
        int pos;
        int x0;
        int x1 = WIDTH - 1;
        int y0;
        int y1 = HEIGHT - 1;
        int x;
        int y;
        int mode;
        int highByte = -1;
        long writes;
        long clipped;
        boolean displayOn;

        void transfer(boolean data, long value, int width) {
            int word = (int) value;
            if (!data) {
                command = word & 0xff;
                commands.merge(command, 1L, Long::sum);
                if (initialCommands.size() < 40) initialCommands.add(String.format("%02x", command));
                pos = 0;
                highByte = -1;
                if (command == 0x2c) {
                    x = x0;
                    y = y0;
                    if (recentWindows != null) recordWindow();
                } else if (command == 0x29 || command == 0x28) {
                    displayOn = command == 0x29;
                }
                return;
            }
            if (command == 0x2c || command == 0x3c) {
                if (width == 2) pixel(word);
                else if (highByte < 0) highByte = word & 0xff;
                else {
                    pixel(highByte << 8 | word & 0xff);
                    highByte = -1;
                }
            } else if (command == 0x2a || command == 0x2b) {
                if (pos < parameter.length) parameter[pos++] = word & 0xff;
                if (pos == parameter.length) {
                    int start = parameter[0] << 8 | parameter[1];
                    int end = parameter[2] << 8 | parameter[3];
                    if (command == 0x2a) {
                        x0 = start;
                        x1 = end;
                    } else {
                        y0 = start;
                        y1 = end;
                    }
                }
            } else if (command == 0x36) {
                mode = word & 0xff;
            }
        }

        private void recordWindow() {
            boolean exchange = (mode & 0x20) != 0;
            int firstX = exchange ? y0 : x0;
            int lastX = exchange ? y1 : x1;
            int firstY = exchange ? x0 : y0;
            int lastY = exchange ? x1 : y1;
            if ((mode & (exchange ? 0x80 : 0x40)) != 0) {
                int oldFirst = firstX;
                firstX = WIDTH - 1 - lastX;
                lastX = WIDTH - 1 - oldFirst;
            }
            if ((mode & (exchange ? 0x40 : 0x80)) != 0) {
                int oldFirst = firstY;
                firstY = HEIGHT - 1 - lastY;
                lastY = HEIGHT - 1 - oldFirst;
            }
            if (recentWindows.size() == 128) recentWindows.removeFirst();
            recentWindows.addLast(new long[]{commands.get(0x2c), firstX, firstY, lastX, lastY, writes});
        }

        String windowStatus() {
            if (recentWindows == null) return "";
            var rows = new StringJoiner(",", ",\"lcd_windows\":[", "]");
            for (long[] window : recentWindows) rows.add(Arrays.toString(window));
            return rows.toString();
        }

        void pixel(int word) {
            boolean exchange = (mode & 0x20) != 0;
            int column = exchange ? y : x;
            int row = exchange ? x : y;
            if (column < WIDTH && row < HEIGHT) {
                if ((mode & (exchange ? 0x80 : 0x40)) != 0) column = WIDTH - 1 - column;
                if ((mode & (exchange ? 0x40 : 0x80)) != 0) row = HEIGHT - 1 - row;
                pixels[row * WIDTH + column] = (short) word;
                writes++;
            } else {
                clipped++;
            }
            if (++x > x1) {
                x = x0;
                if (++y > y1) y = y0;
            }
        }

        long writeFrame(Path frame) throws IOException {
            if (writes == 0) return 0;
            long lit = 0;
            BufferedImage picture = new BufferedImage(WIDTH, HEIGHT, BufferedImage.TYPE_INT_RGB);
            for (int i = 0; i < pixels.length; i++) {
                int color = Short.toUnsignedInt(pixels[i]);
                int red = ((color >>> 11) & 31) * 255 / 31;
                int green = ((color >>> 5) & 63) * 255 / 63;
                int blue = (color & 31) * 255 / 31;
                picture.setRGB(i % WIDTH, i / WIDTH, red << 16 | green << 8 | blue);
                if (color != 0) lit++;
            }
            Path temporary = frame.resolveSibling("lcd.tmp");
            ImageIO.write(picture, "png", temporary.toFile());
            Files.move(temporary, frame, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            return lit;
        }

        void summarize(StringBuilder out, Path frame) throws IOException {
            long lit = writeFrame(frame);
            out.append(String.format("TFT writes=%d clipped=%d nonzero=%d displayOn=%s mode=%02x window=%d,%d..%d,%d%n",
                writes, clipped, lit, displayOn, mode, x0, y0, x1, y1));
            out.append("TFT command sequence: ").append(initialCommands).append('\n');
            out.append("TFT command totals: ").append(commands).append('\n');
        }
    }

    record Access(long address, boolean write, int size) {}
    static class BusLog {
        long count;
        long pc;
        long first;
        long last;
    }

    static class HuntDiagnostics {
        final long caller;
        private final ArrayDeque<long[]> samples = new ArrayDeque<>();
        int failAfter = -1;
        int failed;

        HuntDiagnostics(long caller) {
            this.caller = caller;
        }

        int measure(long steps, int channel, int result) {
            if (failAfter >= 0 && failAfter-- == 0) {
                failed++;
                result = -1;
            }
            if (samples.size() == 32) samples.removeFirst();
            samples.add(new long[]{steps, channel, result < 0 ? -1 : result >>> 8});
            return result;
        }

        String state() {
            return ",\"hunt_adc\":" + Arrays.deepToString(samples.toArray()) + ",\"hunt_adc_faults\":" + failed;
        }
    }

    static class MainTpu4 {
        static final long CLOCK = 0xfffdc4;
        static final long MODULE_STOP = 0xfffdc8;
        static final long START = 0xffffbc;
        static final long SYNC = 0xffffbd;
        static final long CONTROL = 0xfffee0;
        static final long COUNTER = 0xfffee6;
        private static final int DIVIDER = 1024;
        private long base;
        private long startedAt;
        private boolean running;

        void advance(long ticks) { base += ticks; }

        long total(long steps) {
            return base + (running ? (steps - startedAt) / DIVIDER : 0);
        }

        int count(long steps) {
            return (int) (total(steps) & 0xffff);
        }

        void configure(Bus bus, long written, int size) {
            long steps = bus.cpu.steps;
            if (written == COUNTER && size == 2) {
                base = bus.readWord(COUNTER, 2);
                startedAt = steps;
                return;
            }
            if (written != START && written != MODULE_STOP && written != CONTROL && written != CLOCK) return;
            boolean enabled = (bus.raw(START) & 16) != 0 && (bus.readWord(MODULE_STOP, 2) & 1) == 0
                && bus.raw(CONTROL) == 6 && bus.readWord(CLOCK, 2) == 0;
            if (enabled == running) return;
            base = total(steps);
            startedAt = steps;
            running = enabled;
        }
    }

    // Receive capture uses the internal-clock, normal-mode TGRA compare only.
    static class MainTpu3Compare {
        static final long CONTROL = 0xfffff0;
        static final long MODE = 0xfffff1;
        static final long IO_HIGH = 0xfffff2;
        static final long ENABLE = 0xfffff4;
        static final long STATUS = 0xfffff5;
        static final long COUNTER = 0xfffff6;
        static final long COMPARE_A = 0xfffff8;
        static final int VECTOR = 101;
        private static final int CHANNEL_BIT = 1 << 3;
        private long epoch;
        private int counter;
        private int divider;
        private int compare;
        private boolean pending;
        private boolean statusRead;
        private long matches;
        private long coalesced;
        private long interrupts;
        private long lastInterrupt = -1;
        private long maximumInterruptGap;
        private long observedPublishCount;
        private int rawGapTicks;
        private boolean sawPublish;

        void armRawGap(Bus bus, int ticks) {
            observedPublishCount = bus.readWord(0xFEE31C, 4);
            rawGapTicks = ticks;
            sawPublish = false;
        }

        void injectRawGap(Bus bus) {
            if (rawGapTicks == 0) return;
            long published = bus.readWord(0xFEE31C, 4);
            if (sawPublish && published == observedPublishCount) {
                bus.mainTpu4.advance(rawGapTicks);
                System.out.printf("DEC RAW GAP %d %d %d %d%n", bus.cpu.steps, interrupts, published, rawGapTicks);
                rawGapTicks = 0;
                return;
            }
            sawPublish = published != observedPublishCount;
            observedPublishCount = published;
        }

        void tick(long steps) {
            if (divider == 0) return;
            long elapsed = (steps - epoch) / divider;
            if (elapsed == 0) return;
            epoch += elapsed * divider;
            int first = ((compare - counter) & 0xffff) + 1;
            if (elapsed < first) {
                counter = (int) ((counter + elapsed) & 0xffff);
                return;
            }
            int period = compare + 1;
            long remaining = elapsed - first;
            long newMatches = 1 + remaining / period;
            matches += newMatches;
            coalesced += pending ? newMatches : newMatches - 1;
            counter = (int) (remaining % period);
            pending = true;
        }

        void read(Bus bus, long address, byte[] data) {
            if (address == STATUS && data.length == 1) {
                tick(bus.cpu.steps);
                data[0] = (byte) ((data[0] & ~1) | (pending ? 1 : 0));
                if (pending) statusRead = true;
            } else if (address == COUNTER && data.length == 2) {
                tick(bus.cpu.steps);
                bus.cpu.scalarBytes.write(data, 0, 2, counter);
            }
        }

        void write(Bus bus, long address, byte[] data) {
            if (address == STATUS && data.length == 1) {
                tick(bus.cpu.steps);
                if (statusRead && (data[0] & 1) == 0) pending = false;
                statusRead = false;
                return;
            }
            if (address != MainTpu4.START && address != MainTpu4.SYNC && address != MainTpu4.CLOCK
                    && address != MainTpu4.MODULE_STOP && address != CONTROL && address != MODE
                    && address != IO_HIGH && address != COUNTER && address != COMPARE_A) return;
            tick(bus.cpu.steps);
            if (address == COUNTER && data.length == 2) counter = (int) bus.readWord(COUNTER, 2);
            int nextCompare = (int) bus.readWord(COMPARE_A, 2);
            int control = bus.raw(CONTROL);
            boolean available = (bus.raw(MainTpu4.START) & CHANNEL_BIT) != 0
                && (bus.raw(MainTpu4.SYNC) & CHANNEL_BIT) == 0
                && (bus.readWord(MainTpu4.MODULE_STOP, 2) & 1) == 0
                && bus.readWord(MainTpu4.CLOCK, 2) == 0
                && (control & 0xf8) == 0x20 && (bus.raw(MODE) & 15) == 0 && (bus.raw(IO_HIGH) & 15) == 0;
            int nextDivider = available ? switch (control & 7) {
                case 0 -> 1;
                case 1 -> 4;
                case 2 -> 16;
                default -> 0;
            } : 0;
            if (nextDivider != divider || nextCompare != compare || address == COUNTER) epoch = bus.cpu.steps;
            divider = nextDivider;
            compare = nextCompare;
        }

        boolean requested(Bus bus) {
            tick(bus.cpu.steps);
            return pending && (bus.raw(ENABLE) & 1) != 0 && (bus.readWord(MainTpu4.MODULE_STOP, 2) & 1) == 0;
        }

        void accepted(long steps) {
            if (lastInterrupt >= 0) maximumInterruptGap = Math.max(maximumInterruptGap, steps - lastInterrupt);
            lastInterrupt = steps;
            interrupts++;
        }

        String status(long steps) {
            tick(steps);
            return String.format(",\"tpu3_count\":%d,\"tpu3_matches\":%d,\"tpu3_interrupts\":%d,"
                + "\"tpu3_coalesced\":%d,\"tpu3_max_irq_gap\":%d,\"tpu3_pending\":%b",
                counter, matches, interrupts, coalesced, maximumInterruptGap, pending);
        }
    }

    static class DecoderDrainProbe {
        static final long HEAD = 0xfef404L;
        static final long TAIL = 0xfef405L;
        final long entryPc, returnPc, popPc;
        final long feedEntryPc, feedReturnPc;
        private final long[][] bands = new long[2][6];
        private long entered = -1, previousReturn = -1, longestGap;
        private long drainScope = -1, feedScope = -1;
        private long drainSteps, feedSteps, longestDrain, longestFeed, feedCalls;
        private int entryDepth, peakDepth, drainPops;
        private long acceptedArrivals, pops, completed;

        DecoderDrainProbe(String setting) {
            String[] pcs = setting.split(",");
            if (pcs.length != 3 && pcs.length != 5)
                throw new IllegalArgumentException("Decoder drain probe requires three PCs and optionally two feed PCs");
            entryPc = Long.decode(pcs[0]);
            returnPc = Long.decode(pcs[1]);
            popPc = Long.decode(pcs[2]);
            feedEntryPc = pcs.length == 5 ? Long.decode(pcs[3]) : -1;
            feedReturnPc = pcs.length == 5 ? Long.decode(pcs[4]) : -1;
        }

        void reset(Bus bus) {
            entered = previousReturn = -1;
            peakDepth = depth(bus);
            longestGap = acceptedArrivals = pops = completed = 0;
            drainSteps = feedSteps = longestDrain = longestFeed = feedCalls = 0;
            if (drainScope >= 0) drainScope = bus.cpu.steps;
            if (feedScope >= 0) feedScope = bus.cpu.steps;
            for (long[] band : bands) Arrays.fill(band, 0);
        }

        private int depth(Bus bus) {
            return (bus.raw(TAIL) - bus.raw(HEAD)) & 255;
        }

        void queueWrite(Bus bus, long address, int old) {
            if (address == TAIL) {
                acceptedArrivals += (bus.raw(TAIL) - old) & 255;
            } else if (bus.cpu.pc() == popPc) {
                pops++;
                if (entered >= 0) drainPops++;
            }
            peakDepth = Math.max(peakDepth, depth(bus));
        }

        void instruction(Bus bus, long pc, long step) {
            if (pc == entryPc) drainScope = step;
            if (pc == feedEntryPc && drainScope >= 0) feedScope = step;
            if (pc == feedReturnPc && feedScope >= 0) {
                long elapsed = step - feedScope;
                feedSteps += elapsed;
                longestFeed = Math.max(longestFeed, elapsed);
                feedCalls++;
                feedScope = -1;
            }
            if (pc == returnPc && drainScope >= 0) {
                long elapsed = step - drainScope;
                drainSteps += elapsed;
                longestDrain = Math.max(longestDrain, elapsed);
                drainScope = -1;
            }
            if (pc == entryPc) {
                entered = step;
                entryDepth = depth(bus);
                drainPops = 0;
            } else if (pc == returnPc && entered >= 0) {
                long[] band = bands[entryDepth >= 16 ? 1 : 0];
                band[0]++;
                band[1] += entryDepth;
                band[2] += depth(bus);
                band[3] += drainPops;
                band[4] = Math.max(band[4], drainPops);
                band[5] += step - entered;
                completed++;
                if (previousReturn >= 0) longestGap = Math.max(longestGap, step - previousReturn);
                previousReturn = step;
                entered = -1;
            }
        }

        String status(long step) {
            long partialDrain = drainScope < 0 ? 0 : step - drainScope;
            long partialFeed = feedScope < 0 ? 0 : step - feedScope;
            return String.format("{\"arrivals\":%d,\"pops\":%d,\"completed\":%d,\"peak\":%d,"
                + "\"longest_gap_steps\":%d,\"bands\":%s,\"drain_steps\":%d,\"feed_steps\":%d,"
                + "\"feed_calls\":%d,\"longest_drain_steps\":%d,\"longest_feed_steps\":%d}",
                acceptedArrivals, pops, completed, peakDepth, longestGap, Arrays.deepToString(bands),
                drainSteps + partialDrain, feedSteps + partialFeed, feedCalls,
                Math.max(longestDrain, partialDrain), Math.max(longestFeed, partialFeed));
        }
    }

    static class Bus extends BytesPcodeExecutorStatePiece {
        final Chip chip;
        final Cpu cpu;
        final DecoderDrainProbe decoderDrainProbe;
        final DmrCollectorProbe dmrCollectorProbe;
        final MainTpu4 mainTpu4;
        final MainTpu3Compare mainTpu3;
        final Map<Access, BusLog> log = new LinkedHashMap<>();
        final BusLog[] registerLog;
        final long registerLogBase;
        boolean tracing;
        IndexedSpace scalarRam;
        long adcDoneAt;
        boolean huntAdcPending;
        final HuntDiagnostics huntDiagnostics = System.getenv("FT3DR_SIM_HUNT_ADC_RETURN") == null ? null
            : new HuntDiagnostics(Long.decode(System.getenv("FT3DR_SIM_HUNT_ADC_RETURN")));
        int mainAdcChannel;
        final boolean detectorAdcProbe = "1".equals(System.getenv("FT3DR_SIM_DETECTOR_ADC_PROBE"));
        int heldDetectorAdc = -1;
        long omittedDetectorConversions;
        final long[] subAdcDoneAt = new long[2];
        long mainTimerEpoch;
        boolean mainTimerPending;
        boolean mainTimerRequested;
        boolean lcdDmaRequested;
        long subTxReadyAt;
        long gpsTxReadyAt;
        final long[] timerEpoch = new long[6];
        final boolean[] timerPending = new boolean[6];
        final boolean[] timerRequested = new boolean[6];
        final int[] timerVectors = new int[6];
        boolean timerRoutesDirty = true;
        static final int[] TPU_A_SOURCES = {15, 20, 24, 28, 33, 37};
        static final int[] TPU_DIVISORS = {1, 4, 16, 64, 256, 1024, 1, 1};
        static final long H8_DMA0 = 0xfffc00;
        static final long H8_SCI6_TDR = 0xfff613;

        Bus(Language language, Cpu cpu) {
            super(language, PcodeStateCallbacks.NONE);
            this.cpu = cpu;
            this.chip = cpu.chip;
            String drainPcs = System.getenv("FT3DR_SIM_DEC_DRAIN_PCS");
            decoderDrainProbe = chip == Chip.MAIN && drainPcs != null && !drainPcs.isBlank()
                ? new DecoderDrainProbe(drainPcs) : null;
            String collectorTrace = System.getenv("FT3DR_SIM_DMR_COLLECTOR_TRACE");
            dmrCollectorProbe = chip == Chip.MAIN && cpu.board.bootProbe &&
                cpu.board.nativeDmrBurst != null && collectorTrace != null && !collectorTrace.isBlank()
                ? new DmrCollectorProbe(collectorTrace) : null;
            mainTpu4 = chip == Chip.MAIN && "1".equals(System.getenv("FT3DR_SIM_TPU4")) ? new MainTpu4() : null;
            mainTpu3 = chip == Chip.MAIN && "1".equals(System.getenv("FT3DR_SIM_TPU3")) ? new MainTpu3Compare() : null;
            registerLogBase = chip == Chip.MAIN ? 0xffc000 : 0x80000;
            registerLog = new BusLog[(chip == Chip.MAIN ? 0x4000 : 0x10000) * 6];
        }

        @Override
        protected BytesPcodeExecutorStateSpace newSpace(AddressSpace space) {
            if (!cpu.indexedPages || space != cpu.ram) return super.newSpace(space);
            return chip == Chip.MAIN
                ? new IndexedSpace(language, space, this, new PageRange(0, 0x1000000))
                : new IndexedSpace(language, space, this, new PageRange(0, 0x100000),
                    new PageRange(0x07000000, 0x200000), new PageRange(0xffc00000L, 0x400000));
        }

        @Override
        protected byte[] getVarInternal(AddressSpace space, long address, int size, boolean quantize,
                Reason reason, PcodeStateCallbacks callbacks) {
            long offset = space.isMemorySpace() ? chip.normalize(address) : address;
            byte[] value = super.getVarInternal(space, offset, size, quantize, reason, callbacks);
            if (tracing && space.isMemorySpace() && chip.peripheral(offset)) {
                modelRead(offset, value);
                record(offset, false, value);
            }
            return value;
        }

        @Override
        protected void setVarInternal(AddressSpace space, long address, int size, boolean quantize,
                byte[] value, PcodeStateCallbacks callbacks) {
            long offset = space.isMemorySpace() ? chip.normalize(address) : address;
            boolean reportQueue = decoderDrainProbe != null && space.isMemorySpace() && size == 1
                && (offset == DecoderDrainProbe.HEAD || offset == DecoderDrainProbe.TAIL);
            int old = reportQueue && offset == DecoderDrainProbe.TAIL ? raw(offset) : 0;
            if (tracing && space.isMemorySpace()) {
                if (chip.flash(offset)) {
                    throw new IllegalStateException(String.format("Write to code flash at %08x", offset));
                }
                if (chip.peripheral(offset)) {
                    record(offset, true, value);
                }
            }
            super.setVarInternal(space, offset, size, quantize, value, callbacks);
            if (reportQueue) decoderDrainProbe.queueWrite(this, offset, old);
            if (chip == Chip.MAIN && offset == 0xfeeb22L && size == 1 && space.isMemorySpace()
                && cpu.board.decActivityDrops != null) cpu.board.observeDecActivity(Byte.toUnsignedInt(value[0]));
            if (chip == Chip.MAIN && offset == 0xfeeb20L && size == 2 && space.isMemorySpace() &&
                cpu.board.decDrops != null)
                cpu.board.observeDecDrop(this);
            if (tracing && space.isMemorySpace() && chip.peripheral(offset)) {
                invalidateTimerRoutes(offset, size);
                modelWrite(offset, value);
            }
        }

        private void invalidateTimerRoutes(long address, int size) {
            if (chip == Chip.SUB && address < 0x877d0 && address + size > 0x87780) timerRoutesDirty = true;
        }

        int raw(long address) {
            byte[] page = cpu.indexedPages ? initializedBusPage(address, 1) : null;
            if (page != null) return Byte.toUnsignedInt(page[pageOffset(address)]);
            return Byte.toUnsignedInt(super.getVarInternal(cpu.ram, address, 1, false,
                Reason.INSPECT, PcodeStateCallbacks.NONE)[0]);
        }

        void raw(long address, int value) {
            invalidateTimerRoutes(address, 1);
            super.setVarInternal(cpu.ram, address, 1, false, new byte[]{(byte) value}, PcodeStateCallbacks.NONE);
        }

        long readWord(long address, int size) {
            if (cpu.indexedPages && (size == 1 || size == 2 || size == 4)) {
                byte[] page = initializedBusPage(address, size);
                if (page != null) return cpu.scalarBytes.read(page, pageOffset(address), size);
            }
            return payload(super.getVarInternal(cpu.ram, address, size, false,
                Reason.INSPECT, PcodeStateCallbacks.NONE));
        }

        void writeWord(long address, int size, long data) {
            invalidateTimerRoutes(address, size);
            super.setVarInternal(cpu.ram, address, size, false,
                cpu.thread.getArithmetic().fromConst(data, size), PcodeStateCallbacks.NONE);
        }

        long readScalar(long address, int size) {
            if (address < 0 || address > 0x1_0000_0000L - size) {
                return cpu.scalarBytes.read(cpu.thread.getState().getVar(cpu.ram, address, size, true,
                    Reason.EXECUTE_READ), 0, size);
            }
            address = chip.normalize(address);
            byte[] page = scalarRamPage(address, size);
            if (page != null) return cpu.scalarBytes.read(page, pageOffset(address), size);
            return cpu.scalarBytes.read(getVarInternal(cpu.ram, address, size, false,
                Reason.EXECUTE_READ, PcodeStateCallbacks.NONE), 0, size);
        }

        void writeScalar(long address, int size, long value) {
            if (address < 0 || address > 0x1_0000_0000L - size) {
                cpu.thread.getState().setVar(cpu.ram, address, size, true,
                    cpu.thread.getArithmetic().fromConst(value, size));
                return;
            }
            address = chip.normalize(address);
            byte[] page = chip.flash(address) ? null : scalarRamPage(address, size);
            if (page != null) {
                boolean reportQueue = decoderDrainProbe != null && size == 1
                    && (address == DecoderDrainProbe.HEAD || address == DecoderDrainProbe.TAIL);
                int old = reportQueue && address == DecoderDrainProbe.TAIL ? raw(address) : 0;
                cpu.scalarBytes.write(page, pageOffset(address), size, value);
                if (reportQueue) decoderDrainProbe.queueWrite(this, address, old);
                if (chip == Chip.MAIN && address == 0xfeeb22L && size == 1 && cpu.board.decActivityDrops != null)
                    cpu.board.observeDecActivity((int) value & 255);
                if (chip == Chip.MAIN && address == 0xfeeb20L && size == 2 && cpu.board.decDrops != null)
                    cpu.board.observeDecDrop(this);
            } else {
                byte[] data = new byte[size];
                cpu.scalarBytes.write(data, 0, size, value);
                setVarInternal(cpu.ram, address, size, false, data, PcodeStateCallbacks.NONE);
            }
        }

        private byte[] scalarRamPage(long address, int size) {
            return chip.peripheral(address) ? null : initializedBusPage(address, size);
        }

        private byte[] initializedBusPage(long address, int size) {
            if (scalarRam == null) scalarRam = (IndexedSpace) getForSpace(cpu.ram, false);
            return scalarRam.initializedPage(scalarRam.range(address, size), address, size);
        }

        void modelRead(long address, byte[] value) {
            Board board = cpu.board;
            if (chip == Chip.MAIN) {
                if (board.console && DmrNativeBurstInput.containsBinding(address, value.length)) {
                    long result = board.nativeDmrBurst == null ? 0 : board.nativeDmrBurst.readBinding(board, address);
                    cpu.scalarBytes.write(value, 0, value.length, result);
                    return;
                }
                if (board.console && DmrNativeBurstInput.contains(address, value.length)) {
                    long result = board.nativeDmrBurst == null ? 0 : board.nativeDmrBurst.read(board, address);
                    cpu.scalarBytes.write(value, 0, value.length, result);
                    return;
                }
                if (board.console && DmrCallAdmission.containsMetadata(address, value.length)) {
                    long result = board.dmrCallAdmission == null ? 0 : board.dmrCallAdmission.readMetadata(address);
                    cpu.scalarBytes.write(value, 0, value.length, result);
                    return;
                }
                if (board.console && DmrCallAdmission.contains(address, value.length)) {
                    long result = board.dmrCallAdmission == null ? 0 : board.dmrCallAdmission.read(board, address);
                    cpu.scalarBytes.write(value, 0, value.length, result);
                    return;
                }
                if (address == WiredPacketQueue.BASE + 28 && value.length == 4 && board.runtimeSerial != null) {
                    long attachment = Integer.toUnsignedLong(board.runtimeSerial.connectedGeneration());
                    cpu.scalarBytes.write(value, 0, value.length, attachment);
                    return;
                }
                WiredPacketQueue wired = board.foundryPacket == null ? null : board.foundryPacket.wired;
                if (wired != null && wired.contains(address) && (value.length == 1 || value.length == 4)) {
                    wired.expire(cpu.steps);
                    cpu.scalarBytes.write(value, 0, value.length, wired.read(address, value.length));
                    return;
                }
                if (board.wideband != null && board.wideband.contains(address, value.length)) {
                    cpu.scalarBytes.write(value, 0, 4, board.wideband.read(address, cpu.steps));
                    return;
                }
                if (board.satelliteTracking != null && board.satelliteTracking.contains(address, value.length)) {
                    cpu.scalarBytes.write(value, 0, 4, board.satelliteTracking.readGuest(address, cpu.steps));
                    return;
                }
                if (board.foundryPacket != null && board.foundryPacket.kissIngress != null
                        && board.foundryPacket.kissIngress.contains(address)) {
                    cpu.scalarBytes.write(value, 0, value.length, board.foundryPacket.readKissIngress(cpu, address, value.length));
                    return;
                }
                PhoneLiveTune liveTune = board.guestBluetooth == null ? null : board.guestBluetooth.liveTune;
                if (liveTune != null && liveTune.contains(address)) {
                    cpu.scalarBytes.write(value, 0, value.length,
                        liveTune.read(address, value.length, board.guestBluetooth.subscribedPhone()));
                    return;
                }
                PhoneChannelWrite phoneWrite = board.guestBluetooth == null ? null : board.guestBluetooth.channelWrite;
                if (phoneWrite != null && phoneWrite.contains(address)) {
                    cpu.scalarBytes.write(value, 0, value.length, phoneWrite.read(address, value.length));
                    if (phoneWrite.dropLinkAfterRead(address, value.length)) {
                        GuestBluetoothSessions guest = board.guestBluetooth;
                        guest.peer(board, false, guest.subscribedPhone(), "lost");
                    }
                    return;
                }
                if (board.console) {
                    if (address >= SIM_RX_ACCESSORY && address <= SIM_RX_ACCESSORY + 2 && value.length == 1) {
                        ReceiveAccessory accessory = board.rxAccessory;
                        int field = (int) (address - SIM_RX_ACCESSORY);
                        if (accessory != null) accessory.statusReads[field]++;
                        value[0] = switch (field) {
                            case 0 -> (byte) (accessory == null ? 255 : accessory.connected ? 1 : 0);
                            case 1 -> (byte) (accessory == null ? 0 : accessory.audioMask(board));
                            case 2 -> (byte) (accessory != null && accessory.monitor ? 1 : 0);
                            default -> 0;
                        };
                        return;
                    }
                    if (value.length == 1 && (address == SIM_BLE_KISS_STATE || address == SIM_BLE_KISS_STANDALONE_STATE)) {
                        RadioFoundryPacket packet = board.foundryPacket;
                        if (packet == null) {
                            value[0] = (byte) 255;
                        } else {
                            value[0] = (byte) (address == SIM_BLE_KISS_STATE
                                ? packet.kissState() : packet.standaloneKissState());
                        }
                        return;
                    }
                    if (value.length == 4 && (address == SIM_SCAN_CONFIG || address == SIM_SCAN_ACTIVE_CONFIG)) {
                        int settings = board.foundryScan == null ? -1
                            : board.foundryScan.readConfig(address == SIM_SCAN_ACTIVE_CONFIG ? 1 : 0);
                        ByteBuffer.wrap(value).putInt(settings);
                        return;
                    }
                    if (address == SIM_SCAN_SLOTS && value.length == 4) {
                        ByteBuffer.wrap(value).putInt(board.foundryScan == null ? -1 : board.foundryScan.selectSlots(-1));
                        return;
                    }
                    if (address >= SIM_BT_SESSION && address < SIM_BT_RESPONSE + GuestBluetoothSessions.RESPONSE_LIMIT) {
                        if (board.guestBluetooth != null) board.guestBluetooth.read(board, address, value);
                        else {
                            Arrays.fill(value, (byte) 0);
                            if (address <= SIM_BT_SESSION + 1 && value.length == 1) value[0] = (byte) 255;
                        }
                        return;
                    }
                    if (address >= SIM_DMR_VOICE && address < SIM_DMR_VOICE + 16) {
                        Arrays.fill(value, (byte) 0);
                        ReceiveVoice voice = board.rxAccessory == null ? null : board.rxAccessory.voice;
                        if (voice != null) voice.read(board, address, value);
                        else if (address == SIM_DMR_VOICE && value.length == 1) value[0] = (byte) 255;
                        return;
                    }
                    if (address >= SIM_DMR_RX && address < SIM_DMR_RX_TEXT + RadioFoundryDmr.TEXT_LIMIT) {
                        if (board.foundryDmr != null) board.foundryDmr.read(board, address, value);
                        else {
                            Arrays.fill(value, (byte) 0);
                            if (address == SIM_DMR_RX && value.length == 1) value[0] = (byte) 255;
                        }
                        return;
                    }
                    if (address >= SIM_PACKET_RX && address < SIM_PACKET_RX_TEXT + RadioFoundryPacket.TEXT_LIMIT) {
                        if (board.foundryPacket != null) {
                            board.foundryPacket.refresh(board);
                            board.foundryPacket.read(address, value);
                        } else {
                            Arrays.fill(value, (byte) 0);
                            if ((address == SIM_PACKET_RX || address == SIM_PACKET_RX_SOURCES)
                                    && value.length == 1) value[0] = (byte) 255;
                        }
                        return;
                    }
                    if (address == Ak1574Bus.PORTE && value.length == 1) {
                        int outputs = raw(Ak1574Bus.PEDDR);
                        int latch = raw(Ak1574Bus.PEDR);
                        int pins = value[0] & ~(Ak1574Bus.OUTPUTS) | latch & Ak1574Bus.SELECTS;
                        int lines = Ak1574Bus.CLOCK | Ak1574Bus.DATA;
                        if ((outputs & lines) == 0 && (raw(Ak1574Bus.PEICR) & lines) == lines
                                && (latch & Ak1574Bus.SELECTS) == Ak1574Bus.SELECTS) {
                            int locked = board.lockMask();
                            if ((locked & 1) == 0) pins |= Ak1574Bus.DATA;
                            if ((locked & 2) == 0) pins |= Ak1574Bus.CLOCK;
                            board.pinLockReads++;
                            board.lastPinLockSample = pins & lines;
                        } else {
                            // A lock sample is only valid with both shared bus lines released.
                            pins |= lines;
                            board.invalidPinLockReads++;
                        }
                        if (board.receiveGain != null) pins = (pins & ~0x20) | board.receiveGain.portE(latch, outputs);
                        value[0] = (byte) pins;
                        return;
                    }
                    if (address == SIM_FOUNDRY_SCAN_VIEW && value.length == 1) {
                        value[0] = (byte) (board.foundryScan == null ? 0xf0 : board.foundryScan.view);
                        return;
                    }
                    if (address == SIM_PLL_LOCK && value.length == 1) {
                        board.lockReads++;
                        value[0] = (byte) board.lockMask();
                        return;
                    }
                    if (SimulatedPtt.register(address, value.length)) {
                        long result = board.simulatedPtt == null ? 0 : board.simulatedPtt.read(address, cpu.steps);
                        cpu.scalarBytes.write(value, 0, value.length, result);
                        return;
                    }
                    if (SimulatedPtt.headsetRegister(address, value.length)) {
                        long result = board.simulatedPtt == null ? 0 : board.simulatedPtt.readHeadset(board, address, cpu.steps);
                        cpu.scalarBytes.write(value, 0, value.length, result);
                        return;
                    }
                    if (value.length == 4 && (address == SIM_TOUCH_TAP || address == SIM_MAIN_TICKS)) {
                        cpu.scalarBytes.write(value, 0, value.length,
                            address == SIM_TOUCH_TAP ? board.takeTap() : cpu.steps);
                        return;
                    }
                    if (value.length == 4 && address == SIM_TOUCH_CONTACT) {
                        cpu.scalarBytes.write(value, 0, 4, board.readTouchContact());
                        return;
                    }
                }
                if (board.receiveTuning && value.length == 4
                        && (address == SIM_RX_A_FREQUENCY || address == SIM_RX_B_FREQUENCY)) {
                    int hz = board.frequency(address == SIM_RX_A_FREQUENCY ? Receiver.A : Receiver.B);
                    cpu.scalarBytes.write(value, 0, value.length, hz);
                    return;
                }
                if (address == 0xffff40) {
                    int power = board.keys.contains(Key.POWER) ? 0 : 8;
                    int tone = board.receiveTonePins == null ? 0 : board.receiveTonePins.bits(board);
                    value[0] = (byte) (power | (board.encoderClockHigh.contains(Encoder.DIAL) ? 0x80 : 0) | tone);
                }
                if (address == 0xffff45 && (board.encoderDriveMask & Encoder.VOL.dataMask) != 0) {
                    value[0] = (byte) (value[0] & ~4 | (board.encoderClockHigh.contains(Encoder.VOL) ? 4 : 0));
                }
                if (board.receiveGain != null && address == 0xffff4a && value.length == 1)
                    value[0] = (byte) board.receiveGain.portB(raw(ReceiveGainDac.PBDR), raw(ReceiveGainDac.PBDDR));
                if (board.broadcast != null && address == 0xffff4a && value.length == 1)
                    value[0] = (byte) board.broadcast.portB(value[0], this);
                if (address == 0xffff4c) {
                    int radioSelect = board.receiveGain == null ? raw(0xffff5c) & 0x80
                        : board.receiveGain.portD(raw(0xffff5c), raw(0xfffb8c));
                    value[0] = (byte) board.gpio(address, 0x7f | radioSelect);
                }
                if (address == 0xffff4e) {
                    int pins = 0xb0 | raw(0xffff5e) & 0x0e;
                    if ((board.sub.bus.raw(0x8c002) & board.sub.bus.raw(0x8c022) & 0x20) != 0
                            || (raw(0xfffb8e) & raw(0xffff5e) & 1) != 0) pins |= 1;
                    pins = pins & ~board.encoderDriveMask | board.encoderData;
                    value[0] = (byte) board.gpio(address, pins);
                }
                if (address == 0xfffba0) {
                    int other = raw(0xfffba4) & 0xfc;
                    if (board.receiveGain != null) other = (other & ~0xc0) | board.receiveGain.portH(raw(0xfffba4), raw(0xfffba8));
                    value[0] = (byte) (other | (board.eeprom.lastClock ? 2 : 0)
                        | ((board.eeprom.lastData && !board.eeprom.deviceLow) ? 1 : 0));
                }
                if (address == 0xfffef5) {
                    tickMainTimer();
                    if (mainTimerPending) value[0] |= 1;
                }
                if (mainTpu3 != null) mainTpu3.read(this, address, value);
                if (board.runtimeSerial != null) board.runtimeSerial.read(this, address, value);
                if (mainTpu4 != null && address == MainTpu4.COUNTER && value.length == 2) {
                    cpu.scalarBytes.write(value, 0, 2, mainTpu4.count(cpu.steps));
                }
                if (address == 0xffffa0 && adcDoneAt != 0 && cpu.steps >= adcDoneAt) {
                    adcDoneAt = 0;
                    int sample = board.adcSample(mainAdcChannel);
                    if (detectorAdcProbe && mainAdcChannel == heldDetectorAdc) {
                        sample = -1;
                        omittedDetectorConversions++;
                    }
                    if (huntAdcPending) {
                        sample = huntDiagnostics.measure(cpu.steps, mainAdcChannel, sample);
                        huntAdcPending = false;
                    }
                    if (sample >= 0) {
                        value[0] = (byte) (value[0] & ~0x20 | 0x80);
                        raw(address, value[0]);
                        writeWord(0xffff90 + 2L * mainAdcChannel, 2, sample);
                    }
                }
                if (address == 0xfff614) value[0] = (byte) (0x84 | (board.toMain.isEmpty() ? 0 : 0x40));
                if (address == 0xfff615 && !board.toMain.isEmpty()) {
                    value[0] = board.toMain.remove().byteValue();
                    if (board.subPcmTrace != null)
                        board.subPcmTrace.observeMainRead(board, Byte.toUnsignedInt(value[0]));
                }
            } else {
                if (address == 0x8c042) {
                    int outputs = raw(0x8c002) & raw(0x8c022);
                    if ((board.main.bus.raw(0xfffb8e) & board.main.bus.raw(0xffff5e) & 1) != 0) outputs |= 0x20;
                    value[0] |= (byte) outputs;
                }
                if (address == 0x8003c) {
                    value[0] = (byte) ((raw(0x80032) == 0 ? 1 : 0) | (raw(0x8002a) == 0 ? 4 : 0) | 8);
                }
                if (address >= 0x88115 && address <= 0x88165 && (address & 15) == 5) {
                    int channel = (int) ((address - 0x88115) / 16);
                    tickTimer(channel);
                    if (timerPending[channel]) value[0] |= 1;
                }
                if (address >= 0x88116 && address <= 0x88166 && (address & 15) == 6 && value.length == 2) {
                    int channel = (int) ((address - 0x88116) / 16);
                    tickTimer(channel);
                    long tcr = 0x88110 + 16L * channel;
                    long count = (cpu.steps - timerEpoch[channel]) / TPU_DIVISORS[raw(tcr) & 7];
                    value[0] = (byte) count;
                    value[1] = (byte) (count >>> 8);
                }
                if ((address == 0x89000 || address == 0x89100) && value.length == 2) {
                    int unit = (int) ((address - 0x89000) / 0x100);
                    if (subAdcDoneAt[unit] != 0 && cpu.steps >= subAdcDoneAt[unit]) {
                        value[1] &= 0x7f;
                        writeWord(address, 2, payload(value));
                        subAdcDoneAt[unit] = 0;
                        if (unit == 1) convertTouch();
                    }
                }
                if (address == 0x87630) {
                    value[0] = (byte) ((value[0] & ~0x51) | (subTxEndRequested() ? 1 : 0)
                        | (gpsTxEndRequested() ? 0x10 : 0)
                        | (bluetoothTxEndRequested() ? 0x40 : 0));
                }
                if (address == 0x8a004) {
                    value[0] = (byte) (0x80 | (cpu.steps >= subTxReadyAt ? 4 : 0)
                        | (board.toSub.isEmpty() ? 0 : 0x40));
                }
                if (address == 0x8a005 && !board.toSub.isEmpty()) value[0] = board.toSub.remove().byteValue();
                if (address == 0x8a044) value[0] = (byte) (0x80 | (cpu.steps >= gpsTxReadyAt ? 4 : 0));
                if (address == 0x8a064) {
                    value[0] = (byte) (0x80 | (cpu.steps >= board.bluetooth.txReadyAt ? 4 : 0)
                        | (board.bluetooth.toSub.isEmpty() ? 0 : 0x40));
                }
                if (address == 0x8a065 && !board.bluetooth.toSub.isEmpty()) {
                    value[0] = board.bluetooth.toSub.remove().byteValue();
                    board.bluetooth.received++;
                }
            }
        }

        void modelWrite(long address, byte[] value) {
            Board board = cpu.board;
            int low = Byte.toUnsignedInt(value[0]);
            if (chip == Chip.MAIN) {
                if (board.audioRouteEvents != null && value.length == 1
                        && (address == SIM_RX_AUDIO_ELIGIBILITY || address == 0xffff59)) {
                    System.out.printf("AUDIO ROUTE %d %08x %06x %02x%n", cpu.steps, cpu.pc(), address, low);
                }
                if (board.console && DmrNativeBurstInput.containsBinding(address, value.length)) return;
                if (board.console && DmrNativeBurstInput.contains(address, value.length)) {
                    if (board.nativeDmrBurst != null) board.nativeDmrBurst.write(board, address, (int) payload(value));
                    return;
                }
                WiredPacketQueue wired = board.foundryPacket == null ? null : board.foundryPacket.wired;
                if (wired != null && wired.contains(address)) {
                    if (value.length == 4 && address == WiredPacketQueue.BASE + 24) wired.ack((int) payload(value));
                    if (value.length == 4 && address == WiredPacketQueue.BASE + 20 && payload(value) <= 1
                        && wired.enable(payload(value) == 1) && board.runtimeSerial != null) {
                        board.runtimeSerial.clearWire();
                    }
                    return;
                }
                if (board.wideband != null && board.wideband.contains(address, value.length)) {
                    int offset = (int) (address - WidebandReceive.BASE);
                    int value32 = (int) payload(value);
                    if (board.widebandTrace && offset % WidebandReceive.STRIDE == 28 && value32 == 0) {
                        System.out.printf("WIDEBAND RELEASE %d %d %d %d%n", cpu.steps,
                            offset / WidebandReceive.STRIDE, board.audioEligibility,
                            board.wideband.read(address, cpu.steps));
                    }
                    board.wideband.write(address, value32, cpu.steps);
                    if (board.widebandTrace && offset % WidebandReceive.STRIDE == 8 && value32 != 0) {
                        System.out.printf("WIDEBAND REQUEST %d %d %d%n", cpu.steps,
                            offset / WidebandReceive.STRIDE, value32);
                    }
                    return;
                }
                if (board.satelliteTracking != null && board.satelliteTracking.contains(address, value.length)) return;
                if (board.foundryPacket != null && board.foundryPacket.kissIngress != null
                        && board.foundryPacket.kissIngress.contains(address)) {
                    board.foundryPacket.writeKissIngress(cpu, address, value.length, payload(value));
                    return;
                }
                PhoneLiveTune liveTune = board.guestBluetooth == null ? null : board.guestBluetooth.liveTune;
                if (liveTune != null && liveTune.contains(address)) {
                    GuestBluetoothSessions guest = board.guestBluetooth;
                    int link = guest.subscribedPhone();
                    if (liveTune.write(address, value.length, payload(value), link))
                        guest.peer(board, false, link, "lost");
                    return;
                }
                PhoneChannelWrite phoneWrite = board.guestBluetooth == null ? null : board.guestBluetooth.channelWrite;
                if (phoneWrite != null && phoneWrite.contains(address)) {
                    phoneWrite.write(address, value.length, payload(value), board.guestBluetooth.subscribedPhone());
                    return;
                }
                if (board.console && address >= SIM_RX_ACCESSORY && address <= SIM_RX_ACCESSORY + 2) {
                    if (board.rxAccessory != null) board.rxAccessory.statusWrites++;
                    return;
                }
                if (board.console && address >= SIM_BT_SESSION
                        && address < SIM_BT_RESPONSE + GuestBluetoothSessions.RESPONSE_LIMIT) {
                    if (board.guestBluetooth != null) board.guestBluetooth.write(board, address, value, payload(value));
                    return;
                }
                if (board.console && address == SIM_DMR_RX_ACK && value.length == 4) {
                    if (board.foundryDmr != null) board.foundryDmr.acknowledge(board, (int) payload(value));
                    return;
                }
                if (board.console && address == SIM_PACKET_RX_SOURCES && value.length == 1) {
                    if (board.foundryPacket != null) board.foundryPacket.captureSources(board, low);
                    return;
                }
                if (board.console && address == SIM_PACKET_RX_ACK && value.length == 4) {
                    if (board.foundryPacket != null) {
                        board.foundryPacket.refresh(board);
                        board.foundryPacket.acknowledge((int) payload(value));
                    }
                    return;
                }
                if (board.foundryPacket != null && address == 0xffff59 && value.length == 1 && (low & 4) == 0) {
                    board.foundryPacket.playbackClosed();
                }
                if (board.console && address == SIM_SCAN_CONFIG && value.length == 4) {
                    if (board.foundryScan != null) board.foundryScan.setConfig((int) payload(value));
                    return;
                }
                if (board.console && address == SIM_SCAN_SLOTS && value.length == 4) {
                    if (board.foundryScan != null) board.foundryScan.selectSlots((int) payload(value));
                    return;
                }
                if (board.console && address == SIM_FOUNDRY_SCAN_EVENT && value.length == 4) {
                    if (board.foundryScan != null) board.foundryScan.update((int) payload(value), cpu.steps);
                    return;
                }
                if (board.console && address == SIM_RX_AUDIO_ELIGIBILITY && value.length == 1) {
                    int lostRoutes = board.audioEligibility & ~low;
                    int nextRoutes = low & 3;
                    if (board.audioRouteEvents != null && nextRoutes != board.audioEligibility) {
                        if (board.audioRouteEvents.size() == 128) board.audioRouteEvents.removeFirst();
                        board.audioRouteEvents.add(new long[]{cpu.steps, nextRoutes});
                    }
                    if ((lostRoutes & 1) != 0) board.audioAClosed++;
                    if ((lostRoutes & 2) != 0) board.audioBClosed++;
                    board.usesAudioEligibility = true;
                    board.audioEligibility = nextRoutes;
                    return;
                }
                if (value.length == 4 && (address == SIM_RX_A_FREQUENCY || address == SIM_RX_B_FREQUENCY)) {
                    if (board.receivePll != null) {
                        board.receivePll.mailboxWrites++;
                        return;
                    }
                    if (board.receiveTuning) {
                        board.tune(address == SIM_RX_A_FREQUENCY ? Receiver.A : Receiver.B, payload(value));
                        return;
                    }
                }
                if (board.receiveGain != null && (address == ReceiveGainDac.PBDR || address == ReceiveGainDac.PBDDR
                    || address == 0xffff59 || address == 0xffff5c || address == 0xfffb8c || address == Ak1574Bus.PEDR
                    || address == Ak1574Bus.PEDDR || address == 0xfffba4 || address == 0xfffba8)) {
                    ReceiveGainDac gain = board.receiveGain;
                    int direction = raw(ReceiveGainDac.PBDDR);
                    int latch = raw(ReceiveGainDac.PBDR);
                    if (address == ReceiveGainDac.PBDR || address == ReceiveGainDac.PBDDR)
                        gain.guestPortB(latch, direction);
                    int pb = gain.portB(latch, direction);
                    int pe = raw(Ak1574Bus.PEDR);
                    boolean inactive = (pb & 0xdc) == 0xdc && gain.portD(raw(0xffff5c), raw(0xfffb8c)) != 0
                        && gain.portE(pe, raw(Ak1574Bus.PEDDR)) == 0 && (pe & 0xc0) == 0xc0
                        && gain.portH(raw(0xfffba4), raw(0xfffba8)) == 0xc0;
                    gain.sample(pb, direction, inactive, (raw(0xffff59) & 4) != 0,
                                cpu.steps, board.radioAudioTrace != null);
                }
                if (board.console && SimulatedPtt.register(address, value.length) && board.simulatedPtt != null)
                    board.simulatedPtt.write(address, payload(value), cpu.steps);
                if (board.console && SimulatedPtt.headsetRegister(address, value.length) && board.simulatedPtt != null)
                    board.simulatedPtt.writeHeadset(board, address, payload(value), cpu.steps);
                if (board.console && DmrCallAdmission.contains(address, value.length) && board.dmrCallAdmission != null) {
                    int decision = (int) payload(value);
                    boolean commit = (address - DmrCallAdmission.BASE) % DmrCallAdmission.STRIDE == 44;
                    if (commit) board.dmrCallAdmission.observeDecisionWrite(board, address, decision);
                    board.dmrCallAdmission.write(board, address, decision);
                    if (!commit) board.dmrCallAdmission.observeDecisionWrite(board, address, decision);
                }
                if (board.radioAudioTrace != null && BroadcastTuner.pinRegister(address))
                    board.radioAudioTrace.pins(this,cpu.steps);
                if (board.broadcast != null && BroadcastTuner.pinRegister(address))
                    board.broadcast.pins(this, cpu.steps);
                if (board.receivePll != null && (address == Ak1574Bus.PEDR || address == Ak1574Bus.PEDDR)) {
                    board.receivePll.pins(board, raw(Ak1574Bus.PEDR), raw(Ak1574Bus.PEDDR));
                }
                if (address == 0xffffa0 && (low & 0x20) != 0) {
                    mainAdcChannel = low & 7;
                    adcDoneAt = cpu.steps + 22;
                    huntAdcPending = huntDiagnostics != null && (mainAdcChannel == 3 || mainAdcChannel == 5)
                        && (readWord(cpu.reg("er7") & 0xffffff, 4) & 0xffffff) == huntDiagnostics.caller;
                }
                if (address == 0xfffba4 || address == 0xfffba8) {
                    board.eeprom.tick(raw(0xfffba4), raw(0xfffba8), cpu.steps, this);
                }
                if (address == 0xfffef5 && (low & 1) == 0) {
                    mainTimerPending = false;
                    mainTimerRequested = false;
                }
                if (address == 0xfffef6 || address == 0xffffbc) mainTimerEpoch = cpu.steps;
                if (mainTpu4 != null) mainTpu4.configure(this, address, value.length);
                if (mainTpu3 != null) mainTpu3.write(this, address, value);
                if (board.runtimeSerial != null) board.runtimeSerial.write(this, address, value);
                if (address == H8_SCI6_TDR && (raw(0xfff612) & 0x20) != 0) board.transmit(Chip.MAIN, low);
                if (address >= Beeper.CONTROL && address <= Beeper.COUNTER) board.beeper.refresh(this);
            } else {
                if (address == 0x88100) {
                    for (int channel = 0; channel < 6; channel++) {
                        if ((low & (1 << channel)) == 0) timerEpoch[channel] = cpu.steps;
                    }
                }
                if (address >= 0x88115 && address <= 0x88165 && (address & 15) == 5 && (low & 1) == 0) {
                    int channel = (int) ((address - 0x88115) / 16);
                    timerPending[channel] = false;
                    timerRequested[channel] = false;
                }
                if (address >= 0x88116 && address <= 0x88166 && (address & 15) == 6) {
                    timerEpoch[(int) ((address - 0x88116) / 16)] = cpu.steps;
                }
                if ((address == 0x89000 || address == 0x89100) && value.length == 2 && (value[1] & 0x80) != 0) {
                    subAdcDoneAt[(int) ((address - 0x89000) / 0x100)] = cpu.steps + 64;
                }
                if (address == 0x8281e && (low & 0x10) == 0) lcdDmaRequested = false;
                if (address == 0x8281d && (low & 1) != 0 && (raw(0x8281c) & 1) != 0) transferLcdDma();
                if (address == 0x06000000) board.display.transfer((raw(0x8c028) & 4) != 0, payload(value), value.length);
                if (address == 0x8a003 && (raw(0x8a002) & 0x20) != 0) {
                    board.transmit(Chip.SUB, low);
                    subTxReadyAt = cpu.steps + 256;
                }
                // The GPS UART shifts transmitted bytes even when no GPS receiver is present.
                if (address == 0x8a043 && (raw(0x8a042) & 0x20) != 0) gpsTxReadyAt = cpu.steps + 256;
                if (address == 0x8c022 || address == 0x8c028) {
                    board.bluetooth.pinsChanged((raw(0x8c022) & 4) != 0, (raw(0x8c028) & 0x80) != 0);
                }
                if (address == 0x8a063 && (raw(0x8a062) & 0x20) != 0 && board.bluetooth.released) {
                    board.bluetooth.tx(low, cpu.steps);
                }
            }
        }

        boolean subTxEndRequested() {
            return subTxReadyAt != 0 && cpu.steps >= subTxReadyAt
                && (raw(0x8a002) & 0x24) == 0x24 && (raw(0x87670) & 1) != 0;
        }

        boolean gpsTxEndRequested() {
            return gpsTxReadyAt != 0 && cpu.steps >= gpsTxReadyAt
                && (raw(0x8a042) & 0x24) == 0x24 && (raw(0x87670) & 0x10) != 0;
        }

        boolean bluetoothTxEndRequested() {
            long ready = cpu.board.bluetooth.txReadyAt;
            return ready != 0 && cpu.steps >= ready && (raw(0x8a062) & 0x24) == 0x24
                && (raw(0x87670) & 0x40) != 0;
        }

        void convertTouch() {
            TouchPoint touch = cpu.board.touch;
            int x = 0;
            int y = 0;
            if (touch != null) {
                cpu.board.touchScans++;
                // Board GPIO switches between contact detection and the two axis gradients.
                x = (raw(0x8c025) & 0x40) != 0 ? 0xfff
                    : touchSample(Tft.WIDTH - touch.x(), Tft.WIDTH, 130, 0xf00, 256);
                y = touchSample(Tft.HEIGHT - touch.y(), Tft.HEIGHT, 120, 0xeec, 276);
            }
            writeWord(0x89144, 2, x);
            writeWord(0x89146, 2, y);
        }

        int touchSample(int position, int extent, int lowOffset, int highLimit, int highOffset) {
            int target = position * 4095;
            int low = 0;
            int high = 0xfff;
            while (low < high) {
                int middle = (low + high) / 2;
                if (calibrateTouch(middle, lowOffset, highLimit, highOffset) * extent < target) low = middle + 1;
                else high = middle;
            }
            if (low == 0) return 0;
            int upper = calibrateTouch(low, lowOffset, highLimit, highOffset) * extent;
            int lower = calibrateTouch(low - 1, lowOffset, highLimit, highOffset) * extent;
            return target - lower < upper - target ? low - 1 : low;
        }

        int calibrateTouch(int sample, int lowOffset, int highLimit, int highOffset) {
            if (sample <= 999) return Math.max(0, sample - lowOffset);
            if (sample >= highLimit) return 4095;
            return sample >= 3001 ? sample + highOffset : sample;
        }

        boolean mainSciDma(long mode) {
            return (mode & 0x8000f0c0L) == 0x80000080L && raw(0xfffd20) == 225
                && readWord(H8_DMA0 + 4, 4) == H8_SCI6_TDR;
        }

        void transferMainSciByte(long mode) {
            long source = readWord(H8_DMA0, 4) & 0xffffff;
            long remaining = (readWord(H8_DMA0 + 12, 4) - 1) & 0xffffffffL;
            int value = raw(source);
            raw(H8_SCI6_TDR, value);
            cpu.board.transmit(Chip.MAIN, value);
            cpu.board.mainDmaBytes++;
            writeWord(H8_DMA0, 4, source + 1);
            writeWord(H8_DMA0 + 12, 4, remaining);
            if (remaining == 0) writeWord(H8_DMA0 + 20, 4, (mode & ~0x80000000L) | 0x10000);
        }

        void transferLcdDma() {
            long source = readWord(0x82800, 4);
            long destination = readWord(0x82804, 4);
            long count = (readWord(0x82808, 4) & 0x3ff) * readWord(0x8280c, 2);
            if (destination != 0x06000000 || count == 0 || count > Tft.WIDTH * Tft.HEIGHT) {
                throw new IllegalStateException(String.format("Unmodeled EXDMAC transfer %08x → %08x, %d words",
                    source, destination, count));
            }
            byte[] words = super.getVarInternal(cpu.ram, source, (int) count * 2, false,
                Reason.INSPECT, PcodeStateCallbacks.NONE);
            for (int i = 0; i < words.length; i += 2) {
                int word = Byte.toUnsignedInt(words[i]) | Byte.toUnsignedInt(words[i + 1]) << 8;
                cpu.board.display.transfer(true, word, 2);
            }
            cpu.board.dmaWords += count;
            raw(0x8281c, 0);
            raw(0x8281d, raw(0x8281d) & 0x10);
            raw(0x8281e, 0x10);
            lcdDmaRequested = true;
        }

        void tickMainTimer() {
            if ((raw(0xffffbc) & 0x20) == 0) return;
            long period = (readWord(0xfffef8, 2) + 1) * TPU_DIVISORS[raw(0xfffef0) & 7];
            if (cpu.steps - mainTimerEpoch >= period) {
                mainTimerEpoch += (cpu.steps - mainTimerEpoch) / period * period;
                mainTimerPending = true;
                mainTimerRequested = true;
            }
        }

        void tickTimer(int channel) {
            if ((raw(0x88100) & (1 << channel)) == 0) return;
            long period = timerPeriod(channel);
            if (cpu.steps - timerEpoch[channel] >= period) {
                timerEpoch[channel] += (cpu.steps - timerEpoch[channel]) / period * period;
                timerPending[channel] = true;
                timerRequested[channel] = true;
            }
        }

        long timerPeriod(int channel) {
            long tcr = 0x88110 + 16L * channel;
            return (readWord(tcr + 8, 2) + 1) * TPU_DIVISORS[raw(tcr) & 7];
        }

        int tpuInterruptVector(int channel) {
            return timerRequested[channel] ? timerRoute(channel) : -1;
        }

        int timerRoute(int channel) {
            if ((raw(0x88114L + 16L * channel) & 1) == 0) return -1;
            if (timerRoutesDirty) {
                Arrays.fill(timerVectors, -1);
                for (int vector = 128; vector < 208; vector++) {
                    int source = raw(0x87700L + vector);
                    for (int n = 0; n < TPU_A_SOURCES.length; n++) {
                        if (timerVectors[n] < 0 && source == TPU_A_SOURCES[n]) timerVectors[n] = vector;
                    }
                }
                timerRoutesDirty = false;
            }
            return timerVectors[channel];
        }

        void record(long address, boolean write, byte[] value) {
            record(address, write, value.length, payload(value), -1, 1);
        }

        void record(Access access, long value, long pc, int count) {
            record(access.address(), access.write(), access.size(), value, pc, count);
        }

        private void record(long address, boolean write, int size, long value, long pc, int count) {
            long offset = address - registerLogBase;
            int width = switch (size) {
                case 1 -> 0;
                case 2 -> 1;
                case 4 -> 2;
                default -> -1;
            };
            int index = width >= 0 && offset >= 0 && offset < registerLog.length / 6
                ? 6 * (int) offset + (write ? 3 : 0) + width : -1;
            BusLog detail = index < 0 ? null : registerLog[index];
            if (detail == null) {
                detail = log.computeIfAbsent(new Access(address, write, size), unused -> {
                    BusLog row = new BusLog();
                    row.pc = pc < 0 ? cpu.pc() : pc;
                    row.first = value;
                    return row;
                });
                if (index >= 0) registerLog[index] = detail;
            }
            detail.count += count;
            detail.last = value;
        }

        long payload(byte[] value) {
            long word = 0;
            for (int i = 0; i < value.length && i < Long.BYTES; i++) {
                int lane = chip.order == ByteOrder.BIG_ENDIAN ? value.length - 1 - i : i;
                word |= (long) Byte.toUnsignedInt(value[i]) << (8 * lane);
            }
            return word;
        }

        void summary(StringBuilder out) {
            log.entrySet().stream().sorted((a, b) -> Long.compare(b.getValue().count, a.getValue().count))
                .limit(220).forEach(entry -> {
                    var access = entry.getKey();
                    var row = entry.getValue();
                    out.append(String.format("%s %08x %-2d %8d first=%08x last=%08x pc=%08x%n",
                       access.write ? "W" : "R", access.address, access.size,
                       row.count, row.first, row.last, row.pc));
                });
        }
    }

    static class BoardState extends BytesPcodeExecutorState {
        BoardState(BytesPcodeExecutorStatePiece piece) {
            super(piece);
        }
    }

    static class ScratchSpace extends BytesPcodeExecutorStateSpace {
        private static final int FAST_RANGE = 1 << 20;
        private final BitSet written = new BitSet();

        ScratchSpace(Language language, AddressSpace space, BytesPcodeExecutorStatePiece local) {
            super(language, space, local);
        }

        @Override
        public void write(long offset, byte[] value, int start, int size, PcodeStateCallbacks callbacks) {
            super.write(offset, value, start, size, callbacks);
            if (offset >= 0 && offset <= FAST_RANGE - size) {
                written.set((int) offset, (int) offset + size);
            }
        }

        @Override
        public byte[] read(long offset, int size, Reason reason, PcodeStateCallbacks callbacks) {
            if (offset >= 0 && offset <= FAST_RANGE - size
                    && written.nextClearBit((int) offset) >= offset + size) {
                return readBytes(offset, size, reason);
            }
            return super.read(offset, size, reason, callbacks);
        }

        @Override
        public void clear() {
            super.clear();
            written.clear();
        }
    }

    static final class PageRange {
        static final int PAGE = ghidra.generic.util.datastruct.SemisparseByteArray.BLOCK_SIZE;
        final long base;
        final int length;
        final byte[][] pages;
        final boolean[] fullPages;
        final BitSet written = new BitSet();

        PageRange(long base, int length) {
            this.base = base;
            this.length = length;
            pages = new byte[length / PAGE][];
            fullPages = new boolean[pages.length];
        }

        void mark(int first, int size) {
            written.set(first, first + size);
            if (size >= PAGE) {
                int firstComplete = (first + PAGE - 1) / PAGE;
                int endComplete = (first + size) / PAGE;
                Arrays.fill(fullPages, firstComplete, endComplete, true);
            }
        }
    }

    static final class UniquePages extends BytesPcodeExecutorStateSpace {
        record Page(byte[] data, BitSet initialized) {}

        final Map<Long, Page> pages = new HashMap<>();
        private long recentBase;
        private Page recent;

        UniquePages(Language language, AddressSpace space, BytesPcodeExecutorStatePiece piece) {
            super(language, space, piece);
        }

        private Page page(long base, boolean create) {
            if (recent != null && recentBase == base) return recent;
            var found = pages.get(base);
            if (found == null && create) {
                found = new Page(bytes.getDirect(base), new BitSet(PageRange.PAGE));
                pages.put(base, found);
            }
            recentBase = base;
            recent = found;
            return found;
        }

        private boolean initialized(Page page, int start, int size) {
            if (page == null) return false;
            for (int i = start; i < start + size; i++) {
                if (!page.initialized().get(i)) return false;
            }
            return true;
        }

        @Override
        public byte[] read(long offset, int size, Reason reason, PcodeStateCallbacks callbacks) {
            int start = (int) (offset & (PageRange.PAGE - 1));
            if (size > 0 && size <= Long.BYTES && size <= PageRange.PAGE - start) {
                var page = page(offset - start, false);
                if (initialized(page, start, size)) return Arrays.copyOfRange(page.data(), start, start + size);
            }
            return super.read(offset, size, reason, callbacks);
        }

        @Override
        public void write(long offset, byte[] value, int start, int size, PcodeStateCallbacks callbacks) {
            int position = (int) (offset & (PageRange.PAGE - 1));
            if (size > 0 && size <= Long.BYTES && size <= PageRange.PAGE - position) {
                long base = offset - position;
                var page = page(base, false);
                if (initialized(page, position, size)) {
                    System.arraycopy(value, start, page.data(), position, size);
                    callbacks.dataWritten(piece, space.getAddress(offset), size, value);
                    return;
                }
                super.write(offset, value, start, size, callbacks);
                page(base, true).initialized().set(position, position + size);
                return;
            }
            super.write(offset, value, start, size, callbacks);
        }

        @Override
        public void clear() {
            super.clear();
            pages.clear();
            recent = null;
        }
    }

    static final class IndexedSpace extends BytesPcodeExecutorStateSpace {
        final PageRange[] ranges;

        IndexedSpace(Language language, AddressSpace space, BytesPcodeExecutorStatePiece piece,
                PageRange... ranges) {
            super(language, space, piece);
            this.ranges = ranges;
        }

        PageRange range(long offset, int size) {
            for (PageRange range : ranges) {
                if (offset >= range.base && offset - range.base <= range.length - size) return range;
            }
            return null;
        }

        byte[] initializedPage(PageRange range, long offset, int size) {
            if (range == null || size <= 0) return null;
            int start = (int) (offset - range.base);
            if (size > PageRange.PAGE - (start % PageRange.PAGE)) return null;
            int index = start / PageRange.PAGE;
            if (!range.fullPages[index]) {
                if (size > Long.BYTES) return null;
                for (int i = start; i < start + size; i++) {
                    if (!range.written.get(i)) return null;
                }
            }
            byte[] page = range.pages[index];
            if (page == null) range.pages[index] = page = bytes.getDirect(range.base + (long) index * PageRange.PAGE);
            return page;
        }

        @Override
        public byte[] read(long offset, int size, Reason reason, PcodeStateCallbacks callbacks) {
            byte[] page = initializedPage(range(offset, size), offset, size);
            if (page == null) return super.read(offset, size, reason, callbacks);
            int start = (int) (offset % PageRange.PAGE);
            return Arrays.copyOfRange(page, start, start + size);
        }

        @Override
        public void write(long offset, byte[] value, int start, int size, PcodeStateCallbacks callbacks) {
            PageRange range = range(offset, size);
            byte[] page = initializedPage(range, offset, size);
            if (page != null) {
                System.arraycopy(value, start, page, (int) (offset % PageRange.PAGE), size);
                callbacks.dataWritten(piece, space.getAddress(offset), size, value);
                return;
            }
            super.write(offset, value, start, size, callbacks);
            if (range != null) {
                range.mark((int) (offset - range.base), size);
            }
        }

        @Override
        public void clear() {
            super.clear();
            for (PageRange range : ranges) {
                range.written.clear();
                Arrays.fill(range.pages, null);
                Arrays.fill(range.fullPages, false);
            }
        }
    }

    private static int pageOffset(long offset) {
        return (int) (offset & (PageRange.PAGE - 1));
    }

    static final class ScalarBytes {
        final boolean bigEndian;

        ScalarBytes(ByteOrder order) {
            bigEndian = order == ByteOrder.BIG_ENDIAN;
        }

        long read(byte[] data, int offset, int size) {
            int first = data[offset] & 255;
            if (size == 1) return first;
            int second = data[offset + 1] & 255;
            if (size == 2) return bigEndian ? first << 8 | second : second << 8 | first;
            int third = data[offset + 2] & 255;
            int fourth = data[offset + 3] & 255;
            int value = bigEndian ? first << 24 | second << 16 | third << 8 | fourth
                : fourth << 24 | third << 16 | second << 8 | first;
            return Integer.toUnsignedLong(value);
        }

        void write(byte[] data, int offset, int size, long value) {
            if (size == 1) {
                data[offset] = (byte) value;
            } else if (size == 2) {
                int word = bigEndian ? Short.reverseBytes((short) value) : (short) value;
                data[offset] = (byte) word;
                data[offset + 1] = (byte) (word >>> 8);
            } else {
                int word = bigEndian ? Integer.reverseBytes((int) value) : (int) value;
                data[offset] = (byte) word;
                data[offset + 1] = (byte) (word >>> 8);
                data[offset + 2] = (byte) (word >>> 16);
                data[offset + 3] = (byte) (word >>> 24);
            }
        }
    }

    static final class LocalPiece extends BytesPcodeExecutorStatePiece {
        final Cpu cpu;

        LocalPiece(Cpu cpu, PcodeStateCallbacks callbacks) {
            super(cpu.language, callbacks);
            this.cpu = cpu;
        }

        @Override
        protected BytesPcodeExecutorStateSpace newSpace(AddressSpace space) {
            if (cpu.indexedPages && cpu.wideScratch && space.isUniqueSpace()) {
                return new UniquePages(cpu.language, space, this);
            }
            if (cpu.indexedPages && (space.isUniqueSpace() || space.isRegisterSpace())) {
                return new IndexedSpace(cpu.language, space, this, new PageRange(0, 1 << 20));
            }
            return space.isUniqueSpace() ? new ScratchSpace(cpu.language, space, this) : super.newSpace(space);
        }

        BytesPcodeExecutorStateSpace localSpace(AddressSpace addressSpace) {
            return getForSpace(addressSpace, true);
        }
    }

    static final class ScalarOperand {
        final ScalarBytes bytes;
        final long offset;
        final int size;
        final int position;
        final BytesPcodeExecutorStateSpace local;
        final Bus bus;
        final boolean unique;
        final boolean constant;
        final long immediate;
        // The runner retains these register and unique-space pages for the lifetime of the CPU.
        private byte[] data;

        ScalarOperand(Cpu cpu, Varnode varnode) {
            bytes = cpu.scalarBytes;
            offset = varnode.getOffset();
            size = varnode.getSize();
            position = pageOffset(offset);
            AddressSpace space = varnode.getAddress().getAddressSpace();
            unique = space.isUniqueSpace();
            constant = space.isConstantSpace();
            immediate = offset & mask(size);
            local = space.isRegisterSpace() || space.isUniqueSpace() ? cpu.scalarLocal.localSpace(space) : null;
            bus = space.equals(cpu.ram) ? cpu.bus : null;
        }

        long read() {
            if (local == null) {
                return bus == null ? immediate : bus.readScalar(offset, size);
            }
            byte[] page = data == null ? resolve() : data;
            return page == null ? bytes.read(local.read(offset, size, Reason.EXECUTE_READ, PcodeStateCallbacks.NONE),
                0, size) : bytes.read(page, position, size);
        }

        void write(long value) {
            if (bus != null) {
                bus.writeScalar(offset, size, value);
                return;
            }
            byte[] page = data == null ? resolve() : data;
            if (page != null) {
                bytes.write(page, position, size, value);
            } else {
                byte[] initial = new byte[size];
                bytes.write(initial, 0, size, value);
                local.write(offset, initial, 0, size, PcodeStateCallbacks.NONE);
            }
        }

        private byte[] resolve() {
            if (local instanceof IndexedSpace space) {
                data = space.initializedPage(space.range(offset, size), offset, size);
            } else if (local instanceof UniquePages space && size <= PageRange.PAGE - position) {
                var page = space.page(offset - position, false);
                if (space.initialized(page, position, size)) data = page.data();
            }
            return data;
        }

        static long mask(int size) {
            return (1L << (Byte.SIZE * size)) - 1;
        }
    }

    record ScalarOperation(int opcode, ScalarOperand output, ScalarOperand left, ScalarOperand right) {
        void execute(Bus bus) {
            long a = left.read();
            if (opcode == PcodeOp.LOAD) {
                output.write(bus.readScalar(a, output.size));
                return;
            }
            long b = right == null ? 0 : right.read();
            if (opcode == PcodeOp.STORE) {
                bus.writeScalar(a, right.size, b);
                return;
            }
            int bits = left.size * Byte.SIZE;
            long value = switch (opcode) {
                case PcodeOp.COPY, PcodeOp.INT_ZEXT -> a;
                case PcodeOp.INT_2COMP -> -a;
                case PcodeOp.INT_NEGATE -> ~a;
                case PcodeOp.BOOL_NEGATE -> truth(a == 0);
                case PcodeOp.INT_ADD -> a + b;
                case PcodeOp.INT_SUB -> a - b;
                case PcodeOp.INT_MULT -> a * b;
                case PcodeOp.INT_AND, PcodeOp.BOOL_AND -> a & b;
                case PcodeOp.INT_OR, PcodeOp.BOOL_OR -> a | b;
                case PcodeOp.INT_XOR, PcodeOp.BOOL_XOR -> a ^ b;
                case PcodeOp.INT_EQUAL -> truth(a == b);
                case PcodeOp.INT_NOTEQUAL -> truth(a != b);
                case PcodeOp.INT_LESS -> truth(a < b);
                case PcodeOp.INT_LESSEQUAL -> truth(a <= b);
                default -> extended(opcode, a, b, bits, right == null ? 0 : right.size * Byte.SIZE);
            };
            output.write(value);
        }

        static long extended(int opcode, long a, long b, int leftBits, int rightBits) {
            return switch (opcode) {
                case PcodeOp.INT_SEXT -> signed(a, leftBits);
                case PcodeOp.INT_SLESS -> truth(signed(a, leftBits) < signed(b, rightBits));
                case PcodeOp.INT_SLESSEQUAL -> truth(signed(a, leftBits) <= signed(b, rightBits));
                case PcodeOp.INT_CARRY -> truth(a + b >= (1L << leftBits));
                case PcodeOp.INT_SCARRY -> truth(overflows(signed(a, leftBits) + signed(b, leftBits), leftBits));
                case PcodeOp.INT_SBORROW -> truth(overflows(signed(a, leftBits) - signed(b, leftBits), leftBits));
                case PcodeOp.INT_LEFT -> b >= leftBits ? 0 : a << b;
                case PcodeOp.INT_RIGHT -> b >= leftBits ? 0 : a >>> b;
                case PcodeOp.INT_SRIGHT -> signed(a, leftBits) >> Math.min(b, leftBits);
                case PcodeOp.PIECE -> a << rightBits | b;
                case PcodeOp.SUBPIECE -> b >= leftBits / Byte.SIZE ? 0 : a >>> (b * Byte.SIZE);
                default -> throw new IllegalStateException("Unsupported scalar p-code " + opcode);
            };
        }

        private static long signed(long value, int bits) {
            int shift = Long.SIZE - bits;
            return (value << shift) >> shift;
        }

        private static boolean overflows(long value, int bits) {
            return value != signed(value, bits);
        }

        private static long truth(boolean value) {
            return value ? 1 : 0;
        }
    }

    interface ScalarKernel {
        void execute(ScalarOperation[] operations, Bus bus);
    }

    // Reuse a host bytecode template for instructions with the same p-code operations.
    // Guest addresses and operands still come from the verified Ghidra decode.
    static final class ScalarKernels {
        private static final ClassDesc KERNEL = ClassDesc.of("RunFt3dr$ScalarKernel");
        private static final ClassDesc OPERATION = ClassDesc.of("RunFt3dr$ScalarOperation");
        private static final ClassDesc OPERAND = ClassDesc.of("RunFt3dr$ScalarOperand");
        private static final ClassDesc BUS = ClassDesc.of("RunFt3dr$Bus");
        private static final MethodTypeDesc EXECUTE = MethodTypeDesc.of(CD_void, OPERATION.arrayType(), BUS);
        private static final MethodTypeDesc GET_OPERAND = MethodTypeDesc.of(OPERAND);
        private static final MethodTypeDesc READ = MethodTypeDesc.of(CD_long);
        private static final MethodTypeDesc WRITE = MethodTypeDesc.of(CD_void, CD_long);
        private record Operation(int opcode, int output, int width, int left, int right, int leftWidth, int rightWidth,
                                 boolean leftImmediate, boolean rightImmediate) {}
        private static final Map<List<Operation>, ScalarKernel> templates = new HashMap<>();

        static ScalarKernel forOperations(ScalarOperation[] operations, ScalarOperand condition, ScalarOperand target,
                                          boolean scratchLocals) {
            if (operations.length < 2 || operations.length > 24) return null;
            Map<ScalarOperand, Integer> slots = scratchLocals
                ? scratchSlots(operations, condition, target) : Map.of();
            List<Operation> shape = new ArrayList<>(operations.length);
            for (ScalarOperation operation : operations) {
                int output = slot(slots, operation.output());
                shape.add(new Operation(operation.opcode(), output, output == 0 ? 0 : operation.output().size,
                    slot(slots, operation.left()), slot(slots, operation.right()), operation.left().size,
                    operation.right() == null ? 0 : operation.right().size, operation.left().constant,
                    operation.right() != null && operation.right().constant));
            }
            ScalarKernel existing = templates.get(shape);
            if (existing != null || templates.size() >= 768) return existing;
            return templates.computeIfAbsent(List.copyOf(shape), ScalarKernels::compile);
        }

        private static int slot(Map<ScalarOperand, Integer> slots, ScalarOperand operand) {
            return operand == null ? 0 : slots.getOrDefault(operand, 0);
        }

        private static Map<ScalarOperand, Integer> scratchSlots(ScalarOperation[] operations,
                                                                ScalarOperand condition, ScalarOperand target) {
            var unique = new LinkedHashSet<ScalarOperand>();
            for (ScalarOperation operation : operations) {
                addUnique(unique, operation.left());
                addUnique(unique, operation.right());
                addUnique(unique, operation.output());
            }
            addUnique(unique, condition);
            addUnique(unique, target);

            // Ghidra unique-space values are instruction temporaries. Only use host locals
            // for exact-width, definition-before-use ranges with no overlapping operand.
            var slots = new HashMap<ScalarOperand, Integer>();
            for (ScalarOperand operand : unique) {
                if (operand == condition || operand == target) continue;
                boolean safe = true;
                for (ScalarOperand other : unique) {
                    if (operand != other && operand.offset < other.offset + other.size &&
                            other.offset < operand.offset + operand.size) {
                        safe = false;
                        break;
                    }
                }
                if (!safe) continue;
                boolean assigned = false;
                for (ScalarOperation op : operations) {
                    boolean used = op.left() == operand || op.right() == operand;
                    boolean output = op.output() == operand;
                    if (used && !assigned) {
                        safe = false;
                        break;
                    }
                    if (output) assigned = true;
                }
                if (safe && assigned) slots.put(operand, 4 + 2 * slots.size());
            }
            return slots;
        }

        private static void addUnique(LinkedHashSet<ScalarOperand> target, ScalarOperand operand) {
            if (operand != null && operand.unique) target.add(operand);
        }

        private static ScalarKernel compile(List<Operation> shape) {
            try {
                var lookup = MethodHandles.lookup();
                return (ScalarKernel) lookup.defineHiddenClass(classBytes(shape), true,
                        MethodHandles.Lookup.ClassOption.NESTMATE)
                    .lookupClass().getDeclaredConstructor().newInstance();
            } catch (ReflectiveOperationException failure) {
                throw new IllegalStateException("Could not initialize scalar p-code template", failure);
            }
        }

        private static byte[] classBytes(List<Operation> shape) {
            return ClassFile.of().build(ClassDesc.of("FT3DRScalarKernel"), code -> code
                .withFlags(ClassFile.ACC_PUBLIC | ClassFile.ACC_FINAL | ClassFile.ACC_SUPER)
                .withInterfaceSymbols(KERNEL)
                .withMethodBody("<init>", MethodTypeDesc.of(CD_void), ClassFile.ACC_PUBLIC,
                    init -> init.aload(0).invokespecial(CD_Object, "<init>", MethodTypeDesc.of(CD_void)).return_())
                .withMethodBody("execute", EXECUTE, ClassFile.ACC_PUBLIC, body -> {
                    for (int index = 0; index < shape.size(); index++) {
                        body.aload(1).ldc(index).aaload().astore(3);
                        emitOperation(body, shape.get(index));
                    }
                    body.return_();
                }));
        }

        private static void emitOperation(CodeBuilder body, Operation operation) {
            int opcode = operation.opcode();
            switch (opcode) {
                case PcodeOp.LOAD -> {
                    output(body, operation);
                    body.aload(2);
                    value(body, "left", operation.left(), operation.leftImmediate());
                    operand(body, "output");
                    body.getfield(OPERAND, "size", CD_int);
                    body.invokevirtual(BUS, "readScalar", MethodTypeDesc.of(CD_long, CD_long, CD_int));
                }
                case PcodeOp.STORE -> {
                    body.aload(2);
                    value(body, "left", operation.left(), operation.leftImmediate());
                    operand(body, "right");
                    body.getfield(OPERAND, "size", CD_int);
                    value(body, "right", operation.right(), operation.rightImmediate());
                    body.invokevirtual(BUS, "writeScalar", MethodTypeDesc.of(CD_void, CD_long, CD_int, CD_long));
                    return;
                }
                case PcodeOp.COPY, PcodeOp.INT_ZEXT, PcodeOp.INT_2COMP, PcodeOp.INT_NEGATE, PcodeOp.BOOL_NEGATE -> {
                    output(body, operation);
                    value(body, "left", operation.left(), operation.leftImmediate());
                    switch (opcode) {
                        case PcodeOp.INT_2COMP -> body.lneg();
                        case PcodeOp.INT_NEGATE -> body.ldc(-1L).lxor();
                        case PcodeOp.BOOL_NEGATE -> {
                            body.lconst_0().lcmp();
                            compare(body, PcodeOp.INT_EQUAL);
                        }
                        default -> { }
                    }
                }
                case PcodeOp.INT_ADD, PcodeOp.INT_SUB, PcodeOp.INT_MULT, PcodeOp.INT_AND, PcodeOp.BOOL_AND,
                     PcodeOp.INT_OR, PcodeOp.BOOL_OR, PcodeOp.INT_XOR, PcodeOp.BOOL_XOR, PcodeOp.INT_EQUAL,
                     PcodeOp.INT_NOTEQUAL, PcodeOp.INT_LESS, PcodeOp.INT_LESSEQUAL -> {
                    output(body, operation);
                    value(body, "left", operation.left(), operation.leftImmediate());
                    value(body, "right", operation.right(), operation.rightImmediate());
                    switch (opcode) {
                        case PcodeOp.INT_ADD -> body.ladd();
                        case PcodeOp.INT_SUB -> body.lsub();
                        case PcodeOp.INT_MULT -> body.lmul();
                        case PcodeOp.INT_AND, PcodeOp.BOOL_AND -> body.land();
                        case PcodeOp.INT_OR, PcodeOp.BOOL_OR -> body.lor();
                        case PcodeOp.INT_XOR, PcodeOp.BOOL_XOR -> body.lxor();
                        default -> {
                            body.lcmp();
                            compare(body, opcode);
                        }
                    }
                }
                default -> {
                    output(body, operation);
                    body.ldc(opcode);
                    value(body, "left", operation.left(), operation.leftImmediate());
                    if (operation.rightWidth() == 0) body.lconst_0();
                    else value(body, "right", operation.right(), operation.rightImmediate());
                    body.ldc(operation.leftWidth() * Byte.SIZE);
                    body.ldc(operation.rightWidth() * Byte.SIZE);
                    body.invokestatic(OPERATION, "extended",
                        MethodTypeDesc.of(CD_long, CD_int, CD_long, CD_long, CD_int, CD_int));
                }
            }
            if (operation.output() == 0) {
                body.invokevirtual(OPERAND, "write", WRITE);
            } else {
                body.ldc(ScalarOperand.mask(operation.width())).land().lstore(operation.output());
            }
        }

        private static void operand(CodeBuilder body, String field) {
            body.aload(3).invokevirtual(OPERATION, field, GET_OPERAND);
        }

        private static void output(CodeBuilder body, Operation operation) {
            if (operation.output() == 0) operand(body, "output");
        }

        private static void value(CodeBuilder body, String field, int slot, boolean immediate) {
            if (slot != 0) {
                body.lload(slot);
                return;
            }
            operand(body, field);
            if (immediate) body.getfield(OPERAND, "immediate", CD_long);
            else body.invokevirtual(OPERAND, "read", READ);
        }

        private static void compare(CodeBuilder body, int opcode) {
            var yes = body.newLabel();
            var done = body.newLabel();
            switch (opcode) {
                case PcodeOp.INT_EQUAL -> body.ifeq(yes);
                case PcodeOp.INT_NOTEQUAL -> body.ifne(yes);
                case PcodeOp.INT_LESS -> body.iflt(yes);
                case PcodeOp.INT_LESSEQUAL -> body.ifle(yes);
                default -> throw new IllegalArgumentException("Unsupported scalar comparison");
            }
            body.lconst_0().goto_(done).labelBinding(yes).lconst_1().labelBinding(done);
        }
    }

    record ScalarProgram(ScalarOperation[] operations, Address branch, ScalarOperand condition, ScalarOperand target,
                         ScalarKernel kernel) {
        static ScalarProgram compile(Cpu cpu, PcodeProgram program) {
            var operations = new ArrayList<ScalarOperation>();
            var operands = new HashMap<Varnode, ScalarOperand>();
            Address branch = null;
            ScalarOperand condition = null;
            ScalarOperand target = null;
            for (var op : program.getCode()) {
                if (branch != null) return null;
                int opcode = op.getOpcode();
                switch (opcode) {
                    case PcodeOp.BRANCH, PcodeOp.CBRANCH, PcodeOp.CALL -> {
                        branch = op.getInput(0).getAddress();
                        if (!branch.getAddressSpace().equals(cpu.ram)) return null;
                        if (opcode == PcodeOp.CBRANCH) {
                            condition = operand(cpu, operands, op.getInput(1));
                            if (condition == null) return null;
                        }
                        continue;
                    }
                    case PcodeOp.BRANCHIND, PcodeOp.CALLIND, PcodeOp.RETURN -> {
                        branch = op.getSeqnum().getTarget();
                        target = operand(cpu, operands, op.getInput(0));
                        if (!branch.getAddressSpace().equals(cpu.ram) || target == null) return null;
                        continue;
                    }
                    case PcodeOp.LOAD, PcodeOp.STORE -> {
                        var space = op.getInput(0);
                        if (!space.isConstant() || space.getOffset() != cpu.ram.getSpaceID()) return null;
                    }
                    case PcodeOp.COPY, PcodeOp.INT_ZEXT, PcodeOp.INT_SEXT, PcodeOp.INT_2COMP,
                         PcodeOp.INT_NEGATE, PcodeOp.BOOL_NEGATE, PcodeOp.INT_ADD, PcodeOp.INT_SUB,
                         PcodeOp.INT_MULT, PcodeOp.INT_AND, PcodeOp.BOOL_AND, PcodeOp.INT_OR,
                         PcodeOp.BOOL_OR, PcodeOp.INT_XOR, PcodeOp.BOOL_XOR, PcodeOp.INT_EQUAL,
                         PcodeOp.INT_NOTEQUAL, PcodeOp.INT_LESS, PcodeOp.INT_LESSEQUAL, PcodeOp.INT_SLESS,
                         PcodeOp.INT_SLESSEQUAL, PcodeOp.INT_CARRY, PcodeOp.INT_SCARRY, PcodeOp.INT_SBORROW,
                         PcodeOp.INT_LEFT, PcodeOp.INT_RIGHT, PcodeOp.INT_SRIGHT, PcodeOp.PIECE,
                         PcodeOp.SUBPIECE -> { }
                    default -> { return null; }
                }
                ScalarOperand output = operand(cpu, operands, op.getOutput());
                if (opcode != PcodeOp.STORE && (output == null || op.getOutput().isConstant())) return null;
                int firstInput = opcode == PcodeOp.LOAD || opcode == PcodeOp.STORE ? 1 : 0;
                ScalarOperand left = operand(cpu, operands, op.getInput(firstInput));
                boolean binary = op.getNumInputs() > firstInput + 1;
                ScalarOperand right = binary ? operand(cpu, operands, op.getInput(firstInput + 1)) : null;
                if (left == null || binary && right == null) return null;
                operations.add(new ScalarOperation(opcode, output, left, right));
            }
            ScalarOperation[] plan = operations.toArray(ScalarOperation[]::new);
            ScalarKernel kernel = cpu.compileScalars ? ScalarKernels.forOperations(plan, condition, target, cpu.scratchLocals) : null;
            return new ScalarProgram(plan, branch, condition, target, kernel);
        }

        private static ScalarOperand operand(Cpu cpu, Map<Varnode, ScalarOperand> operands, Varnode varnode) {
            if (varnode == null) return null;
            int size = varnode.getSize();
            if (size != 1 && size != 2 && size != 4) return null;
            AddressSpace space = varnode.getAddress().getAddressSpace();
            if (!space.isConstantSpace() && !space.isRegisterSpace() && !space.isUniqueSpace()
                    && !space.equals(cpu.ram)) return null;
            return operands.computeIfAbsent(varnode, key -> new ScalarOperand(cpu, key));
        }

        Address execute(Bus bus) {
            if (kernel == null) {
                for (var operation : operations) operation.execute(bus);
            } else {
                kernel.execute(operations, bus);
            }
            if (target != null) {
                long offset = target.read();
                FlashDecoder decoder = bus.cpu.flashDecoder;
                Address known = decoder == null ? null : decoder.flashAddress(offset);
                return known == null ? branch.getNewAddress(offset, true) : known;
            }
            return condition == null || condition.read() != 0 ? branch : null;
        }
    }

    record DecodeKey(Address address, RegisterValue context) {}
    static final class DecodedInstruction {
        final PseudoInstruction instruction;
        final int lengthWithDelays;
        final PcodeProgram program;
        final Address fallThrough;
        final boolean syncStack;
        final RegisterValue incomingContext;
        Address successor;
        RegisterValue successorContext;
        Boolean writesContext;
        boolean scalarChecked;
        Address stableTarget;
        boolean stableFallThrough;
        Boolean readsCounter;
        ScalarProgram scalarProgram;

        DecodedInstruction(PseudoInstruction instruction, int lengthWithDelays,
                PcodeProgram program, RegisterValue incomingContext) {
            this.instruction = instruction;
            this.lengthWithDelays = lengthWithDelays;
            this.program = program;
            this.fallThrough = instruction.getAddress().addWrap(lengthWithDelays);
            this.incomingContext = incomingContext;
            this.syncStack = Cpu.movesStackBank(instruction);
        }

        boolean readsCounter(Register counter) {
            if (readsCounter != null) return readsCounter;
            Address address = counter.getAddress();
            long first = address.getOffset();
            long end = first + counter.getMinimumByteSize();
            for (var operation : program.getCode()) {
                for (var input : operation.getInputs()) {
                    if (input.getAddress().getAddressSpace().equals(address.getAddressSpace()) &&
                        input.getOffset() < end && input.getOffset() + input.getSize() > first) {
                        return readsCounter = true;
                    }
                }
            }
            return readsCounter = false;
        }

        boolean writesContext(Register register) {
            if (writesContext != null) return writesContext;
            var context = register.getAddress();
            long first = context.getOffset();
            long end = first + register.getMinimumByteSize();
            for (var op : program.getCode()) {
                if (op.getOpcode() == PcodeOp.CALLOTHER ||
                        (op.getOpcode() == PcodeOp.STORE &&
                            (!op.getInput(0).isConstant() || op.getInput(0).getOffset() == context.getAddressSpace().getSpaceID()))) {
                    return writesContext = true;
                }
                var output = op.getOutput();
                if (output != null && output.getAddress().getAddressSpace().equals(context.getAddressSpace()) &&
                        output.getOffset() < end && output.getOffset() + output.getSize() > first) {
                    return writesContext = true;
                }
            }
            return writesContext = false;
        }
    }

    static class FlashDecoder extends SleighInstructionDecoder {
        private static final int MAX_ENTRIES = 65536;
        private final Map<DecodeKey, DecodedInstruction> decoded = new HashMap<>();
        private final boolean cachePcode;
        private final DecodedInstruction[] byFlashByte;
        private final long flashBase;
        private final AddressSpace flashSpace;
        private int entries;
        private DecodedInstruction last;

        FlashDecoder(Language language, PcodeExecutorState<?> state, boolean cachePcode, Chip chip) {
            super(language, state);
            this.cachePcode = cachePcode;
            flashBase = chip.base;
            flashSpace = language.getDefaultSpace();
            byFlashByte = "0".equals(System.getenv("FT3DR_DIRECT_DECODE")) ? null : new DecodedInstruction[chip.size];
        }

        DecodedInstruction cached(Address address, RegisterValue context) {
            DecodedInstruction entry = address.getAddressSpace() == flashSpace ? flashEntry(address.getOffset()) : null;
            return entry != null && Objects.equals(entry.incomingContext, context) ? entry : null;
        }

        Address flashAddress(long address) {
            DecodedInstruction entry = flashEntry(address);
            return entry == null ? null : entry.instruction.getAddress();
        }

        private DecodedInstruction flashEntry(long address) {
            long offset = address - flashBase;
            return byFlashByte != null && offset >= 0 && offset < byFlashByte.length ? byFlashByte[(int) offset] : null;
        }

        @Override
        public PseudoInstruction decodeInstruction(Address address, RegisterValue context) {
            // Both CPUs execute only in immutable code flash. Include the decode context in the cache key.
            long offset = address.getOffset() - flashBase;
            int index = byFlashByte != null && offset >= 0 && offset < byFlashByte.length &&
                address.getAddressSpace() == flashSpace ? (int) offset : -1;
            if (index >= 0) {
                var common = cached(address, context);
                if (common != null) {
                    last = common;
                    return common.instruction;
                }
            }
            DecodeKey key = new DecodeKey(address, context);
            last = decoded.get(key);
            if (last == null) {
                PseudoInstruction instruction = super.decodeInstruction(address, context);
                last = new DecodedInstruction(instruction, super.getLastLengthWithDelays(),
                    cachePcode ? PcodeProgram.fromInstruction(instruction) : null, context);
                if (entries < MAX_ENTRIES) {
                    if (index >= 0 && byFlashByte[index] == null) byFlashByte[index] = last;
                    else decoded.put(key, last);
                    entries++;
                }
            }
            return last.instruction;
        }

        @Override
        public int getLastLengthWithDelays() {
            return last == null ? 0 : last.lengthWithDelays;
        }

        @Override
        public Instruction getLastInstruction() {
            return last == null ? null : last.instruction;
        }
    }

    static class Cpu implements PcodeEmulationCallbacks<byte[]> {
        private static final long H8_DELAY = 0x2472;
        private static final long RX_FILL = 0xffef0594L;
        private static final long RX_FILL_NEXT_ROW = 0xffef05cbL;
        private static final int[] RX_FILL_PATH = {
            0x0594, 0x0596, 0x0598, 0x059c, 0x05a0, 0x05a3, 0x05a7, 0x05a9, 0x05ab, 0x05ad, 0x05af,
            0x05b3, 0x05b5, 0x05b7, 0x05b9, 0x05bb, 0x05bd, 0x05bf, 0x05c1, 0x05c3, 0x05c5, 0x05c9,
        };
        private static final long RX_COPY = 0xffef158fL;
        private static final long RX_COPY_NEXT_ROW = 0xffef17c8L;
        private static final int[] RX_COPY_PATH = {
            0x158f, 0x1591, 0x1593, 0x1738, 0x173a, 0x173c, 0x1740, 0x1744, 0x1747,
            0x174b, 0x174d, 0x174f, 0x1751, 0x1753, 0x1757, 0x1759, 0x175b, 0x175d,
            0x1761, 0x1765, 0x1768, 0x176c, 0x176e, 0x1770, 0x1772, 0x1774, 0x1778,
            0x177a, 0x177c, 0x177e, 0x177f, 0x1781, 0x1783, 0x1788, 0x178b, 0x178d,
            0x178f, 0x1790, 0x1792, 0x1794, 0x1799, 0x179c, 0x179e, 0x17a0, 0x17b1,
            0x17b3, 0x17b5, 0x17b7, 0x17b9, 0x17bb, 0x17bd, 0x17bf, 0x17c3, 0x17c5,
        };
        private static final long RX_TIMER_WAIT = 0xffede315L;
        private static final long[] H8_DELAY_PCS = {0x2472, 0x2474, 0x2476, 0x2478, 0x247a, 0x247c, 0x247e};
        private static final long[] RX_WAIT_PCS = {0xffede315L, 0xffede31aL, 0xffede31cL};
        private static final int[] H8_ADC_POLLS = {0x32da, 0x32f2, 0x3310, 0x3328, 0x334e, 0x3480};
        private static final Access H8_ADC_STATUS = new Access(0xffffa0, false, 1);
        final Chip chip;
        final Board board;
        final byte[] flashImage;
        final String sha256;
        final Language language;
        final Bus bus;
        final ScalarBytes scalarBytes;
        LocalPiece scalarLocal;
        final PcodeThread<byte[]> thread;
        final AddressSpace ram;
        final long reset;
        FlashDecoder flashDecoder;
        final boolean canBatchDelay;
        final boolean batchAdc;
        final boolean batchRxCopy;
        final boolean batchRxFill;
        ScalarOperand copySP, copyR1, copyR2, copyC, copyZ, copyS, copyO, copyI, copyIPL;
        final Map<Long, long[]> adcLoops = new HashMap<>();
        final boolean indexedPages = !"0".equals(System.getenv("FT3DR_INDEXED_PAGES"));
        final boolean wideScratch = !"0".equals(System.getenv("FT3DR_WIDE_SCRATCH"));
        final boolean cacheContext = !"0".equals(System.getenv("FT3DR_CONTEXT_CACHE"));
        final boolean skipUnchangedContext = !"0".equals(System.getenv("FT3DR_UNCHANGED_CONTEXT"));
        final boolean scratchLocals = !"0".equals(System.getenv("FT3DR_SCALAR_TEMP"));
        final boolean compileScalars = !"0".equals(System.getenv("FT3DR_SCALAR_KERNELS"));
        final boolean scalarDispatch = !"0".equals(System.getenv("FT3DR_SCALAR_DISPATCH"));
        final boolean useScalars = !"0".equals(System.getenv("FT3DR_SCALAR_PCODE"));
        final long[] history = new long[32];
        long historyCursor;
        long steps;
        final boolean traceMainStack;
        long minimumMainStack = 0xffffffL;
        long minimumMainStackPc;
        long batchedSteps;
        long scalarSteps;
        long copiedPixels;
        long filledPixels;
        String fault;
        boolean changeStack;
        boolean sleeping;
        long txInterruptAt;
        String oldBank;
        long oldSP;

        Cpu(Board board, Chip chip, byte[] firmware) throws Exception {
            this.board = board;
            this.chip = chip;
            traceMainStack = chip == Chip.MAIN && board.console
                && "1".equals(System.getenv("FT3DR_SIM_TRACE_MAIN_STACK"));
            this.flashImage = firmware;
            sha256 = java.util.HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(firmware));
            if (firmware.length != chip.size) {
                throw new IllegalArgumentException(chip + " flash must be " + chip.size + " bytes");
            }
            canBatchDelay = !"0".equals(System.getenv("FT3DR_FAST_LOOPS")) && (chip == Chip.MAIN
                ? flashMatches(H8_DELAY, "000000000000000000001b7446f2")
                : flashMatches(RX_TIMER_WAIT, "fbee358108f4e020f9"));
            if (chip == Chip.MAIN && canBatchDelay && !"0".equals(System.getenv("FT3DR_ADC_POLL_BATCH"))) {
                for (int address : H8_ADC_POLLS) {
                    if (flashMatches(address, "7ea0735046fa")) {
                        adcLoops.put((long) address, new long[]{address, address + 4});
                    }
                }
            }
            batchAdc = !adcLoops.isEmpty();
            boolean accelerateSurfaces = chip == Chip.SUB && indexedPages && useScalars &&
                !"0".equals(System.getenv("FT3DR_RX_COPY"));
            batchRxCopy = accelerateSurfaces && flashDigestMatches(RX_COPY, RX_COPY_NEXT_ROW,
                "767606d37b31d10893be96716f3b42ad2983924e06540ee96516de2630c600e8");
            batchRxFill = accelerateSurfaces && flashDigestMatches(RX_FILL, RX_FILL_NEXT_ROW,
                "a29bc52f357647cc8d244f31056cad051ddc6d001652589cac357f213e3357c7");
            language = DefaultLanguageService.getLanguageService().getLanguage(new LanguageID(chip.language));
            ram = language.getDefaultSpace();
            scalarBytes = new ScalarBytes(chip.order);
            bus = new Bus(language, this);
            PcodeEmulator emulator = new PcodeEmulator(language, this) {
                @Override
                protected PcodeExecutorState<byte[]> createSharedState() {
                    return new BoardState(bus);
                }

                @Override
                protected PcodeExecutorState<byte[]> createLocalState(PcodeThread<byte[]> thread) {
                    if ("0".equals(System.getenv("FT3DR_FAST_SCRATCH"))) return super.createLocalState(thread);
                    scalarLocal = new LocalPiece(Cpu.this, Cpu.this.wrapFor(thread));
                    return new BoardState(scalarLocal);
                }

                @Override
                protected BytesPcodeThread createThread(String name) {
                    if ("0".equals(System.getenv("FT3DR_DECODE_CACHE"))) return super.createThread(name);
                    boolean cachePcode = !"0".equals(System.getenv("FT3DR_PCODE_CACHE"));
                    return new BytesPcodeThread(name, this) {
                        private ScalarOperand scalarCounter;
                        private boolean counterDirty;

                        @Override
                        protected SleighInstructionDecoder createInstructionDecoder(PcodeExecutorState<byte[]> state) {
                            flashDecoder = new FlashDecoder(language, state, cachePcode, chip);
                            return flashDecoder;
                        }

                        @Override
                        public void executeInstruction() {
                            if (!cachePcode) {
                                super.executeInstruction();
                                return;
                            }
                            if (scalarDispatch && tryCachedScalar()) return;
                            flushCounter();
                            // Follow Ghidra's normal instruction lifecycle with the cached translation.
                            Cpu.this.beforeDecodeInstruction(this, getCounter(), getContext());
                            instruction = decoder.decodeInstruction(getCounter(), getContext());
                            var decoded = ((FlashDecoder) decoder).last;
                            PcodeProgram program = decoded.program;
                            preExecuteInstruction();
                            prepareStackBank(decoded.syncStack);
                            if (useScalars && indexedPages && scalarLocal != null && cacheContext && getContext() != null
                                    && ram.getAddressableUnitSize() == 1) {
                                if (!decoded.scalarChecked) {
                                    decoded.scalarProgram = ScalarProgram.compile(Cpu.this, program);
                                    decoded.scalarChecked = true;
                                }
                                if (decoded.scalarProgram != null) {
                                    Address branch = decoded.scalarProgram.execute(bus);
                                    Address next = branch == null ? decoded.fallThrough : branch;
                                    if (scalarCounter == null && (pc.getMinimumByteSize() == 4
                                            || pc.getMinimumByteSize() == 2 || pc.getMinimumByteSize() == 1)) {
                                        scalarCounter = new ScalarOperand(Cpu.this,
                                            new Varnode(pc.getAddress(), pc.getMinimumByteSize()));
                                    }
                                    if (scalarCounter == null) {
                                        writeCounter(next);
                                    } else {
                                        setCounter(next);
                                        scalarCounter.write(next.getAddressableWordOffset());
                                    }
                                    if (branch != null) decoder.branched(next);
                                    finishCached(decoded, false);
                                    scalarSteps++;
                                    return;
                                }
                            }
                            try {
                                frame = executor.execute(program, getUseropLibrary());
                            } catch (PcodeExecutionException error) {
                                frame = error.getFrame();
                                throw error;
                            }
                            advanceAfterFinished();
                        }

                        private boolean tryCachedScalar() {
                            if (scalarCounter == null || !skipUnchangedContext) return false;
                            FlashDecoder cachedDecoder = (FlashDecoder) decoder;
                            DecodedInstruction decoded = cachedDecoder.cached(getCounter(), getContext());
                            if (decoded == null || decoded.scalarProgram == null || decoded.syncStack ||
                                    (!decoded.stableFallThrough && decoded.stableTarget == null)) return false;
                            // Execute the cached translation once. If its branch reaches a new target,
                            // finish via the normal context and decoder lifecycle before caching that edge.
                            if (decoded.readsCounter(pc)) flushCounter();
                            Address branch = decoded.scalarProgram.execute(bus);
                            Address next = branch == null ? decoded.fallThrough : branch;
                            setCounter(next);
                            counterDirty = true;
                            if (branch != null) cachedDecoder.branched(next);
                            if (branch == null ? !decoded.stableFallThrough : !next.equals(decoded.stableTarget)) {
                                flushCounter();
                                instruction = decoded.instruction;
                                finishCached(decoded, false);
                            }
                            scalarSteps++;
                            return true;
                        }

                        private void flushCounter() {
                            if (!counterDirty) return;
                            scalarCounter.write(getCounter().getAddressableWordOffset());
                            counterDirty = false;
                        }

                        @Override
                        protected void advanceAfterFinished() {
                            if (!cacheContext || !cachePcode || instruction == null || getContext() == null) {
                                super.advanceAfterFinished();
                                return;
                            }
                            var decoded = ((FlashDecoder) decoder).last;
                            finishCached(decoded, frame.isFallThrough());
                        }

                        private void finishCached(DecodedInstruction decoded, boolean fallThrough) {
                            if (fallThrough) writeCounter(decoded.fallThrough);
                            Address next = getCounter();
                            // Each decoded entry is already keyed by the full incoming context.
                            if (!next.equals(decoded.successor)) {
                                decoded.successorContext = new RegisterValue(contextreg, BigInteger.ZERO)
                                    .combineValues(defaultContext.getDefaultValue(contextreg, next))
                                    .combineValues(defaultContext.getFlowValue(getContext()))
                                    .combineValues(getContextAfterCommits());
                                decoded.successor = next;
                            }
                            if (!skipUnchangedContext || !decoded.successorContext.equals(getContext())
                                    || decoded.writesContext(contextreg)) {
                                writeContext(decoded.successorContext);
                            } else if (scalarDispatch && !decoded.syncStack && decoded.scalarProgram != null) {
                                if (next.equals(decoded.fallThrough)) decoded.stableFallThrough = true;
                                else decoded.stableTarget = next;
                            }
                            postExecuteInstruction();
                            Cpu.this.afterExecuteInstruction(this, instruction);
                            frame = null;
                            instruction = null;
                        }
                    };
                }
            };
            bus.setConcrete(ram.getAddress(chip.base), firmware);
            if (chip == Chip.MAIN) {
                bus.setConcrete(ram.getAddress(0xfee000), new byte[0x12000]);
            } else {
                bus.setConcrete(ram.getAddress(0), new byte[0xa6000]);
                bus.setByte(ram.getAddress(0x80000), (byte) 1); // MD pin in normal boot position.
                bus.setByte(ram.getAddress(0x80032), (byte) 1); // Main oscillator stopped at reset.
                bus.setByte(ram.getAddress(0x8002a), (byte) 1); // PLL stopped at reset.
                bus.setConcrete(ram.getAddress(0xc0000), new byte[0x2000]);
                bus.setConcrete(ram.getAddress(0x07000000), new byte[0x200000]);
            }
            int vectorOffset = chip == Chip.MAIN ? 0 : firmware.length - 4;
            reset = chip.normalize(Integer.toUnsignedLong(
                ByteBuffer.wrap(firmware).order(chip.order).getInt(vectorOffset)));
            if (!chip.flash(reset) || (chip == Chip.MAIN && (reset & 1) != 0)) {
                throw new IllegalArgumentException(chip + " reset vector does not point into code flash");
            }
            thread = emulator.newThread(chip.name());
            thread.overrideCounter(ram.getAddress(reset));
            thread.overrideContextWithDefault();
            if (chip == Chip.MAIN) {
                for (int n = 0; n < 8; n++) reg("er" + n, 0);
                for (String flag : new String[]{"I", "UI", "H", "U", "N", "Z", "V", "C"}) reg(flag, 0);
                reg("I", 1);
                reg("exr", 7);
                reg("sbr", 0xffffff00L);
                reg("vbr", 0);
            } else {
                for (int n = 0; n < 16; n++) reg("R" + n, 0);
                for (String control : new String[]{"C", "Z", "S", "O", "I", "U", "PM", "IPL", "LI",
                    "ISP", "USP", "BPC", "BPSW", "INTB", "EXTB"}) reg(control, 0);
            }
            bus.tracing = true;
        }

        boolean flashMatches(long address, String hex) {
            byte[] expected = java.util.HexFormat.of().parseHex(hex);
            int offset = (int) (address - chip.base);
            return Arrays.equals(flashImage, offset, offset + expected.length, expected, 0, expected.length);
        }

        boolean flashDigestMatches(long start, long end, String expected) throws Exception {
            var digest = MessageDigest.getInstance("SHA-256");
            digest.update(flashImage, (int) (start - chip.base), (int) (end - start));
            return java.util.HexFormat.of().formatHex(digest.digest()).equals(expected);
        }

        long pc() {
            return thread.getCounter().getOffset();
        }

        void reg(String name, long value) {
            Register register = language.getRegister(name);
            thread.getState().setVar(register, thread.getArithmetic().fromConst(value, register.getMinimumByteSize()));
        }

        long reg(String name) {
            var value = thread.getState().getVar(language.getRegister(name), Reason.INSPECT);
            return thread.getArithmetic().toLong(value, ghidra.pcode.exec.PcodeArithmetic.Purpose.OTHER);
        }

        String stackBank() {
            return reg("U") == 0 ? "ISP" : "USP";
        }

        @Override
        public void beforeExecuteInstruction(PcodeThread<byte[]> cpu, Instruction insn, PcodeProgram pcode) {
            prepareStackBank(movesStackBank(insn));
        }

        static boolean movesStackBank(Instruction instruction) {
            return switch (instruction.getMnemonicString().toLowerCase(java.util.Locale.ROOT)) {
                case "mvtc", "popc", "mfc", "mvfc", "rte", "rtfi", "setpsw", "clrpsw" -> true;
                default -> false;
            };
        }

        void prepareStackBank(boolean sync) {
            changeStack = chip == Chip.SUB && sync;
            if (changeStack) {
                oldBank = stackBank();
                oldSP = reg("R0");
                reg(oldBank, oldSP);
            }
        }

        @Override
        public void afterExecuteInstruction(PcodeThread<byte[]> cpu, Instruction insn) {
            if (changeStack) {
                String newBank = stackBank();
                if (!newBank.equals(oldBank)) {
                    reg(oldBank, reg("R0"));
                    reg("R0", reg(newBank));
                } else if (reg(newBank) != oldSP) {
                    reg("R0", reg(newBank));
                }
            }
        }

        @Override
        public boolean handleMissingUserop(PcodeThread<byte[]> cpu, PcodeOp op, PcodeFrame frame,
                String name, PcodeUseropLibrary<byte[]> library) {
            if (name.equals("sleep") || name.equals("wait_for_interrupt")) {
                sleeping = true;
                return true;
            }
            return false;
        }

        long status() {
            if (chip == Chip.MAIN) {
                long ccr = 0;
                for (String flag : new String[]{"I", "UI", "H", "U", "N", "Z", "V", "C"}) {
                    ccr = ccr << 1 | reg(flag);
                }
                return ccr;
            }
            return reg("C") | reg("Z") << 1 | reg("S") << 2 | reg("O") << 3
                | reg("I") << 16 | reg("U") << 17 | reg("PM") << 20 | reg("IPL") << 24;
        }

        boolean mainInterrupt(int vector) {
            if (reg("I") != 0) return false;
            long target = bus.readWord((reg("vbr") + vector * 4) & 0xffffff, 4) & 0xffffff;
            if (!chip.flash(target) || (target & 1) != 0) return false;
            long stack = (reg("er7") - 4) & 0xffffff;
            bus.writeWord(stack, 4, status() << 24 | pc() & 0xffffff);
            reg("er7", stack);
            reg("I", 1);
            thread.overrideCounter(ram.getAddress(target));
            sleeping = false;
            return true;
        }

        boolean subInterrupt(int vector) {
            if (reg("I") == 0 || (bus.raw(0x87200L + vector / 8) & (1 << (vector % 8))) == 0) return false;
            int priority = bus.raw(0x87300L + vector) & 15;
            if (priority <= reg("IPL")) return false;
            long target = bus.readWord(reg("INTB") + vector * 4, 4);
            if (!chip.flash(target)) return false;
            long psw = status();
            boolean userStack = reg("U") != 0;
            long stack = userStack ? reg("ISP") : reg("R0");
            if (userStack) reg("USP", reg("R0"));
            bus.writeWord(stack - 4, 4, psw);
            bus.writeWord(stack - 8, 4, pc());
            reg("R0", stack - 8);
            reg("I", 0);
            reg("U", 0);
            reg("PM", 0);
            reg("IPL", priority);
            bus.raw(0x87000L + vector, 0);
            thread.overrideCounter(ram.getAddress(target));
            sleeping = false;
            return true;
        }

        void interrupts() {
            if (chip == Chip.MAIN) {
                if (board.powerPending && (bus.readWord(0xffff34, 2) & 8) != 0) {
                    bus.raw(0xffff37, bus.raw(0xffff37) | 8);
                    if (mainInterrupt(67)) {
                        board.powerPending = false;
                        board.powerInterrupts++;
                        return;
                    }
                }
                // SBYCR.SSBY stops on-chip peripheral clocks during software standby.
                if (sleeping && (bus.raw(0xfffdc6) & 0x80) != 0) return;
                if (bus.mainTpu3 != null) {
                    if (!board.encoderTurns.isEmpty() && steps >= board.nextEncoderAt && deliverEncoderEdge()) return;
                    if (bus.mainTpu3.requested(bus) && mainInterrupt(MainTpu3Compare.VECTOR)) {
                        bus.mainTpu3.injectRawGap(bus);
                        bus.mainTpu3.accepted(steps);
                        return;
                    }
                }
                bus.tickMainTimer();
                if (bus.mainTimerRequested && (bus.raw(0xfffef4) & 1) != 0 && mainInterrupt(110)) {
                    bus.mainTimerRequested = false;
                    board.mainTimerInterrupts++;
                    return;
                }
                if (bus.mainTpu3 == null && !board.encoderTurns.isEmpty()
                        && steps >= board.nextEncoderAt && deliverEncoderEdge()) return;
                int control = bus.raw(0xfff612);
                long dmaMode = bus.readWord(Bus.H8_DMA0 + 20, 4);
                if ((dmaMode & 0x10100) == 0x10100 && mainInterrupt(128)) return;
                if ((control & 0x50) == 0x50 && !board.toMain.isEmpty() && mainInterrupt(224)) {
                    board.mainSerialInterrupts++;
                } else if ((control & 0xa0) == 0xa0 && steps >= txInterruptAt) {
                    if (bus.mainSciDma(dmaMode)) {
                        bus.transferMainSciByte(dmaMode);
                        txInterruptAt = steps + 256;
                    } else if (mainInterrupt(225)) {
                        txInterruptAt = steps + 256;
                        board.mainSerialInterrupts++;
                    }
                }
            } else {
                int control = bus.raw(0x8a002);
                if ((control & 0x50) == 0x50 && !board.toSub.isEmpty() && subInterrupt(58)) {
                    board.subSerialInterrupts++;
                    return;
                } else if ((control & 0xa0) == 0xa0 && steps >= txInterruptAt && subInterrupt(59)) {
                    txInterruptAt = steps + 256;
                    board.subSerialInterrupts++;
                    return;
                }
                if ((bus.raw(0x8a042) & 0xa0) == 0xa0 && steps >= bus.gpsTxReadyAt && subInterrupt(63)) return;
                if (board.bluetooth.released) {
                    int bluetoothControl = bus.raw(0x8a062);
                    if ((bluetoothControl & 0x50) == 0x50 && !board.bluetooth.toSub.isEmpty() && subInterrupt(80)) return;
                    if ((bluetoothControl & 0xa0) == 0xa0 && steps >= board.bluetooth.txReadyAt && subInterrupt(81)) return;
                }
                if ((bus.subTxEndRequested() || bus.gpsTxEndRequested() || bus.bluetoothTxEndRequested())
                        && subInterrupt(110)) {
                    board.subTxEndInterrupts++;
                    return;
                }
                if (bus.lcdDmaRequested && (bus.raw(0x82813) & 0x10) != 0 && subInterrupt(126)) {
                    bus.lcdDmaRequested = false;
                    return;
                }
                for (int channel = 0; channel < 6; channel++) {
                    bus.tickTimer(channel);
                    int vector = bus.tpuInterruptVector(channel);
                    if (vector >= 0 && subInterrupt(vector)) {
                        bus.timerRequested[channel] = false;
                        board.timerInterrupts++;
                        board.subTimerInterrupts[channel]++;
                        break;
                    }
                }
            }
        }

        boolean deliverEncoderEdge() {
            EncoderTurn turn = board.encoderTurns.element();
            Encoder encoder = turn.encoder();
            int mask = 1 << encoder.irq;
            if ((bus.readWord(0xffff34, 2) & mask) == 0 || !mainInterrupt(64 + encoder.irq)) return false;
            // Each encoder interrupts on both edges of one phase. Its other phase supplies direction.
            bus.writeWord(0xffff36, 2, bus.readWord(0xffff36, 2) | mask);
            board.encoderDriveMask |= encoder.dataMask;
            if (turn.clockwise() != board.encoderClockHigh.contains(encoder)) {
                board.encoderData |= encoder.dataMask;
            } else {
                board.encoderData &= ~encoder.dataMask;
            }
            if (!board.encoderClockHigh.remove(encoder)) board.encoderClockHigh.add(encoder);
            board.encoderTurns.remove();
            board.encoderInterrupts++;
            board.nextEncoderAt = steps + 1_000_000;
            return true;
        }

        int executeNops(long address, long remaining) {
            // NOP has no architectural effect other than advancing the instruction counter.
            // Stop at the next interrupt poll boundary, just as the normal stepping loop would.
            if (chip != Chip.MAIN || (address & 1) != 0) return 0;
            int start = (int) address;
            if (start + 1 >= flashImage.length || flashImage[start] != 0 || flashImage[start + 1] != 0) return 0;
            int max = (int) Math.min(remaining, 128 - (steps & 127));
            int length = 1;
            while (length < max && start + 2 * length + 1 < flashImage.length
                    && flashImage[start + 2 * length] == 0 && flashImage[start + 2 * length + 1] == 0) {
                length++;
            }
            if (length != 0) thread.overrideCounter(ram.getAddress(address + 2L * length));
            return length;
        }

        boolean batchDelay(long address, long remaining) {
            if (!canBatchDelay) return false;
            boolean adc = batchAdc && address >= 0x32da && address <= 0x3480 && bus.adcDoneAt > steps;
            if (!adc && address != H8_DELAY && address != RX_TIMER_WAIT) return false;
            int budget = (int) Math.min(remaining, 128 - (steps & 127));
            if (adc && budget >= 2) {
                long[] loop = adcLoops.get(address);
                if (loop != null) {
                    int status = bus.raw(0xffffa0);
                    if ((status & 0x20) != 0) {
                        int iterations = (int) Math.min(budget / 2, (bus.adcDoneAt - steps + 1) / 2);
                        // These reads still see ADST set. Leave the first completed read to the ADC model.
                        reg("Z", 0);
                        bus.record(H8_ADC_STATUS, status, address, iterations);
                        accountForLoop(loop, iterations);
                        return true;
                    }
                }
            }
            if (chip == Chip.MAIN && address == H8_DELAY && budget >= H8_DELAY_PCS.length) {
                long count = reg("er4");
                if (count < 2 || count > Integer.MAX_VALUE) return false;
                int iterations = (int) Math.min(count - 1, budget / H8_DELAY_PCS.length);
                reg("er4", count - iterations);
                // Every batched DEC has a strictly positive result.
                reg("N", 0);
                reg("Z", 0);
                reg("V", 0);
                accountForLoop(H8_DELAY_PCS, iterations);
                return true;
            }
            if (chip != Chip.SUB || address != RX_TIMER_WAIT || budget < RX_WAIT_PCS.length) return false;
            int status = bus.raw(0x88135);
            if ((status & 1) != 0 || bus.timerPending[2]) return false;
            int iterations = budget / RX_WAIT_PCS.length;
            if ((bus.raw(0x88100) & 4) != 0) {
                long period = (bus.readWord(0x88138, 2) + 1) * Bus.TPU_DIVISORS[bus.raw(0x88130) & 7];
                long untilCompare = bus.timerEpoch[2] + period - steps;
                // BTST reads the timer on the second instruction. Let p-code handle the first set flag.
                if (untilCompare <= 1) return false;
                iterations = (int) Math.min(iterations, (untilCompare + 1) / RX_WAIT_PCS.length);
            }
            reg("R14", 0x88135);
            reg("Z", 1);
            bus.record(new Access(0x88135, false, 1), status, 0xffede31aL, iterations);
            accountForLoop(RX_WAIT_PCS, iterations);
            return true;
        }

        void accountForLoop(long[] addresses, int iterations) {
            int count = iterations * addresses.length;
            for (int i = Math.max(0, count - history.length); i < count; i++) {
                history[(int) ((historyCursor + i) & (history.length - 1))] = addresses[i % addresses.length];
            }
            historyCursor += count;
            steps += count;
            batchedSteps += count;
        }

        ScalarOperand registerOperand(String name) {
            Register register = language.getRegister(name);
            return new ScalarOperand(this, new Varnode(register.getAddress(), register.getMinimumByteSize()));
        }

        private void prepareSurfaceRegisters() {
            if (copySP != null) return;
            copySP = registerOperand("R0");
            copyR1 = registerOperand("R1");
            copyR2 = registerOperand("R2");
            copyC = registerOperand("C");
            copyZ = registerOperand("Z");
            copyS = registerOperand("S");
            copyO = registerOperand("O");
            copyI = registerOperand("I");
            copyIPL = registerOperand("IPL");
        }

        private boolean fillPixels(long remaining) {
            if (remaining < RX_FILL_PATH.length) return false;
            prepareSurfaceRegisters();
            int count = surfaceBudget(remaining) / RX_FILL_PATH.length;
            if (count == 0) return false;
            long sp = copySP.read();
            if (!copyRAM(sp, 0x18)) return false;
            long surface = bus.readScalar(sp + 0x14, 4);
            long rect = bus.readScalar(sp + 0x10, 4);
            if (!copyDescriptor(surface, 16, sp, 0x18) || !copyDescriptor(rect, 6, sp, 0x18)) return false;
            int column = (int) bus.readScalar(sp + 0xc, 2);
            int width = (int) bus.readScalar(rect + 4, 2);
            if (column >= width) return false;
            count = Math.min(count, width - column);
            long row = bus.readScalar(sp + 0xa, 2) + bus.readScalar(rect + 2, 2);
            long index = 320 * row + bus.readScalar(rect, 2) + column;
            long destination = bus.readScalar(surface + 0xc, 4) + 2 * index;
            int size = 2 * count;
            if ((destination & 1) != 0 || !copyRAM(destination, size) || overlaps(destination, size, sp, 0x18)
                    || overlaps(destination, size, surface, 16) || overlaps(destination, size, rect, 6)) return false;
            long pixel = bus.readScalar(sp + 0xe, 2);
            for (int offset = 0; offset < size; offset += 2) bus.writeScalar(destination + offset, 2, pixel);
            int nextColumn = column + count;
            boolean endOfRow = nextColumn == width;
            bus.writeScalar(sp, 4, destination + size - 2);
            bus.writeScalar(sp + 4, 4, index + count - 1);
            bus.writeScalar(sp + 0xc, 2, nextColumn);
            copyR1.write(rect);
            copyR2.write(nextColumn);
            surfaceCompare(endOfRow);
            finishSurfaceRun(RX_FILL_PATH, count * RX_FILL_PATH.length, endOfRow ? RX_FILL_NEXT_ROW : RX_FILL);
            filledPixels += count;
            return true;
        }

        private boolean copyPixels(long remaining) {
            // Mode 14 copies opaque RGB565 pixels between firmware RAM surfaces. Keep timer polls,
            // both rectangle pointers, frame locals, final flags and the interrupted PC intact.
            int loop = RX_COPY_PATH.length;
            if (remaining < loop - 1) return false;
            prepareSurfaceRegisters();
            long sp = copySP.read();
            if (!copyRAM(sp, 0x30) || bus.readScalar(sp + 0x24, 4) != 14) return false;
            int budget = surfaceBudget(remaining);
            if (budget < loop - 1) return false;
            int row = (int) bus.readScalar(sp + 0xc, 2);
            int column = (int) bus.readScalar(sp + 0xe, 2);
            int width = (int) bus.readScalar(sp + 0x16, 2);
            if (column >= width) return false;
            int columnsLeft = width - column;
            int count = budget >= columnsLeft * loop - 1 ? columnsLeft : budget / loop;
            if (count == 0) return false;

            long sourceSurface = bus.readScalar(sp + 0x2c, 4);
            long sourceRectangle = bus.readScalar(sp + 0x28, 4);
            long destinationSurface = bus.readScalar(sp + 0x20, 4);
            long destinationRectangle = bus.readScalar(sp + 0x1c, 4);
            if (!copyDescriptor(sourceSurface, 16, sp, 0x30) || !copyDescriptor(sourceRectangle, 4, sp, 0x30) ||
                !copyDescriptor(destinationSurface, 16, sp, 0x30) || !copyDescriptor(destinationRectangle, 4, sp, 0x30)) {
                return false;
            }

            long sourceIndex = (row + bus.readScalar(sourceRectangle + 2, 2)) * 320
                + bus.readScalar(sourceRectangle, 2) + column;
            long destinationIndex = (row + bus.readScalar(destinationRectangle + 2, 2)) * 320
                + bus.readScalar(destinationRectangle, 2) + column;
            long source = bus.readScalar(sourceSurface + 0xc, 4) + 2 * sourceIndex;
            long destination = bus.readScalar(destinationSurface + 0xc, 4) + 2 * destinationIndex;
            int size = count * 2;
            if (!copyRAM(source, size) || !copyRAM(destination, size) || (source & 1) != 0 ||
                (destination & 1) != 0 || overlaps(source, size, sp, 0x30) || overlaps(destination, size, sp, 0x30) ||
                overlaps(destination, size, sourceSurface, 16) || overlaps(destination, size, destinationSurface, 16) ||
                overlaps(destination, size, sourceRectangle, 4) || overlaps(destination, size, destinationRectangle, 4)) {
                return false;
            }

            // Copy in address order, including if the firmware supplies overlapping surfaces.
            for (int offset = 0; offset < size; offset += 2) {
                bus.writeScalar(destination + offset, 2, bus.readScalar(source + offset, 2));
            }
            int nextColumn = column + count;
            boolean endOfRow = nextColumn == width;
            long lastSource = source + size - 2;
            long lastDestination = destination + size - 2;
            bus.writeScalar(sp, 4, 0);
            bus.writeScalar(sp + 4, 4, destinationIndex + count - 1);
            bus.writeScalar(sp + 8, 4, sourceIndex + count - 1);
            bus.writeScalar(sp + 0xe, 2, nextColumn);
            bus.writeScalar(sp + 0x10, 4, lastDestination);
            bus.writeScalar(sp + 0x18, 4, lastSource);
            copyR1.write(nextColumn);
            copyR2.write(lastDestination);
            surfaceCompare(endOfRow);
            int instructions = count * loop - (endOfRow ? 1 : 0);
            finishSurfaceRun(RX_COPY_PATH, instructions, endOfRow ? RX_COPY_NEXT_ROW : RX_COPY);
            copiedPixels += count;
            return true;
        }

        private void surfaceCompare(boolean equal) {
            copyC.write(equal ? 1 : 0);
            copyZ.write(equal ? 1 : 0);
            copyS.write(equal ? 0 : 1);
            copyO.write(0);
        }

        private int surfaceBudget(long remaining) {
            int nextPoll = 128 - (int) (steps & 127);
            if (remaining <= nextPoll) return (int) remaining;
            long lastPoll = (steps + remaining - 1) & ~127L;
            return copyI.read() == 0 || noSurfaceInterruptBefore(lastPoll) ? (int) remaining : nextPoll;
        }

        private boolean noSurfaceInterruptBefore(long lastPoll) {
            int priority = (int) copyIPL.read();
            int serial = bus.raw(0x8a002);
            if ((serial & 0x50) == 0x50 && !board.toSub.isEmpty() && mayInterrupt(58, priority)) return false;
            if ((serial & 0xa0) == 0xa0 && txInterruptAt <= lastPoll && mayInterrupt(59, priority)) return false;
            int gps = bus.raw(0x8a042);
            if ((gps & 0xa0) == 0xa0 && bus.gpsTxReadyAt <= lastPoll && mayInterrupt(63, priority)) return false;
            int bluetooth = board.bluetooth.released ? bus.raw(0x8a062) : 0;
            if ((bluetooth & 0x50) == 0x50 && !board.bluetooth.toSub.isEmpty() && mayInterrupt(80, priority)) return false;
            if ((bluetooth & 0xa0) == 0xa0 && board.bluetooth.txReadyAt <= lastPoll && mayInterrupt(81, priority)) return false;
            if (mayInterrupt(110, priority)) {
                int sources = bus.raw(0x87670);
                if (surfaceTxEnding(serial, bus.subTxReadyAt, sources & 1, lastPoll)
                        || surfaceTxEnding(gps, bus.gpsTxReadyAt, sources & 0x10, lastPoll)
                        || surfaceTxEnding(bus.raw(0x8a062), board.bluetooth.txReadyAt, sources & 0x40, lastPoll)) {
                    return false;
                }
            }
            if (bus.lcdDmaRequested && (bus.raw(0x82813) & 0x10) != 0 && mayInterrupt(126, priority)) return false;

            int running = bus.raw(0x88100);
            for (int channel = 0; channel < bus.timerEpoch.length; channel++) {
                int vector = bus.timerRoute(channel);
                if (vector < 0 || !mayInterrupt(vector, priority)) continue;
                if (bus.timerRequested[channel] || ((running & (1 << channel)) != 0
                    && bus.timerEpoch[channel] + bus.timerPeriod(channel) <= lastPoll)) return false;
            }
            return true;
        }

        private static boolean surfaceTxEnding(int control, long ready, int source, long lastPoll) {
            return source != 0 && (control & 0x24) == 0x24 && ready != 0 && ready <= lastPoll;
        }

        private boolean mayInterrupt(int vector, int priority) {
            return (bus.raw(0x87200L + vector / 8) & (1 << (vector % 8))) != 0 &&
                (bus.raw(0x87300L + vector) & 15) > priority;
        }

        private void finishSurfaceRun(int[] path, int instructions, long nextPC) {
            thread.overrideCounter(ram.getAddress(nextPC));
            for (int i = Math.max(0, instructions - history.length); i < instructions; i++) {
                history[(int) ((historyCursor + i) & (history.length - 1))] = 0xffef0000L + path[i % path.length];
            }
            historyCursor += instructions;
            long end = steps + instructions;
            long lastPoll = (end - 1) & ~127L;
            if (lastPoll > steps) {
                // No interrupt can fire within this pure-memory span. Timer requests are sticky
                // and the epoch advances arithmetically, so the last crossed poll is sufficient.
                steps = lastPoll;
                for (int channel = 0; channel < bus.timerEpoch.length; channel++) bus.tickTimer(channel);
            }
            steps = end;
            batchedSteps += instructions;
        }

        private boolean copyDescriptor(long address, int bytes, long stack, int frameSize) {
            return copyRAM(address, bytes) && !overlaps(address, bytes, stack, frameSize);
        }

        private boolean copyRAM(long address, int bytes) {
            return chip.ram(address) && chip.ram(address + bytes - 1L);
        }

        private static boolean overlaps(long first, int firstSize, long second, int secondSize) {
            return first < second + secondSize && second < first + firstSize;
        }

        void run(long limit) {
            while (steps < limit && fault == null) {
                if ((steps & 127) == 0 || sleeping) interrupts();
                if (sleeping) return;
                long pc = pc();
                if (traceMainStack) {
                    long stack = chip.normalize(reg("er7"));
                    if ((minimumMainStack != 0xffffffL || chip.ram(stack)) && stack < minimumMainStack) {
                        minimumMainStack = stack;
                        minimumMainStackPc = pc;
                    }
                }
                if (chip == Chip.MAIN && board.simulatedPtt != null && board.simulatedPtt.reconnectInstructionsRemaining > 0) {
                    board.simulatedPtt.reconnectInstructions.add(Long.toHexString(pc));
                    board.simulatedPtt.reconnectInstructionsRemaining--;
                }
                if (bus.decoderDrainProbe != null) bus.decoderDrainProbe.instruction(bus, pc, steps);
                if (bus.dmrCollectorProbe != null) bus.dmrCollectorProbe.instruction(bus, pc);
                if (chip == Chip.MAIN && board.nativeDmrBurst != null && board.nativeDmrBurst.withdrawal != null)
                    board.nativeDmrBurst.withdrawal.instruction(pc, steps);
                if (chip == Chip.SUB && board.satelliteReplay != null) board.satelliteReplay.instruction(this, pc);
                if (chip == Chip.MAIN && board.xombeBootProbe != null) board.xombeBootProbe.instruction(this, pc);
                if (board.subPcmTrace != null &&
                        (chip == Chip.SUB || (pc >= 0x1572 && pc <= 0x1582) ||
                         pc == board.subPcmTrace.deadlinePc))
                    board.subPcmTrace.instruction(this, pc);
                if (!chip.flash(pc)) {
                    fault = String.format("execution outside code flash at %08x", pc);
                    break;
                }
                if (scalarLocal != null) {
                    if (batchRxCopy && pc == RX_COPY && copyPixels(limit - steps)) continue;
                    if (batchRxFill && pc == RX_FILL && fillPixels(limit - steps)) continue;
                }
                if (batchDelay(pc, limit - steps)) continue;
                int nops = executeNops(pc, limit - steps);
                if (nops != 0) {
                    for (int i = 0; i < nops; i++) history[(int) (historyCursor++ & (history.length - 1))] = pc + 2L * i;
                    steps += nops;
                    continue;
                }
                history[(int) (historyCursor++ & (history.length - 1))] = pc;
                try {
                    // This private emulator installs no Ghidra injections or breakpoints.
                    if (scalarDispatch) thread.executeInstruction();
                    else thread.stepInstruction();
                    steps++;
                } catch (RuntimeException error) {
                    fault = error.getClass().getSimpleName() + ": " + error.getMessage();
                }
            }
        }

        void callRxDriver(long entry, long argument) {
            long returnSlot = reg("R0") - 4;
            bus.writeWord(returnSlot, 4, pc());
            reg("R0", returnSlot);
            reg("R1", argument);
            thread.overrideCounter(ram.getAddress(entry));
        }

        void summary(StringBuilder out) {
            out.append(String.format("%s SHA-256 %s%n", chip, sha256));
            if (traceMainStack) {
                out.append(String.format("MAIN stack minimum ER7=%06x PC=%08x%n", minimumMainStack, minimumMainStackPc));
            }
            out.append(String.format("%s batched delay instructions=%d%n", chip, batchedSteps));
            out.append(String.format("%s reset=%08x pc=%08x instructions=%d %s%n",
                chip, reset, pc(), steps, fault == null ? (sleeping ? "waiting for interrupt" : "budget reached") : "stopped: " + fault));
            for (long i = Math.max(0, historyCursor - history.length); i < historyCursor; i++) {
                out.append(String.format("%08x ", history[(int) (i & (history.length - 1))]));
            }
            out.append('\n');

            bus.summary(out);
        }
    }

    static class TouchLatency {
        private static final int HOST_DOWN=0, HOST_UP=1, CONTACT_DOWN=2, CONTACT_UP=3,
            MAIN_DOWN=4, MAIN_UP=5, WIRE_START=6, WIRE_ACK=7, LCD_FIRST=8, LCD_LAST=9, PNG=10;
        private final long[] nanos = new long[11];
        private final long[] steps = new long[nanos.length];
        private int id, x, y, page, acks;
        private boolean samePage;
        private long words, lastWords;
        private long bootWords, bootFirstNanos, bootLastNanos, bootFirstSteps, bootLastSteps;

        void begin(Board board, TouchPoint point) {
            Arrays.fill(nanos, 0);
            Arrays.fill(steps, 0);
            x = point.x();
            y = point.y();
            samePage = x < 0;
            page = board.consolePackets.nativeView.length == 0 ? -1 : board.consolePackets.nativeView[0];
            acks = board.consolePackets.nativeAcks;
            lastWords = words = board.display.writes;
            id++;
            note(HOST_DOWN, board.main.steps);
        }

        void note(int phase, long step) {
            if (id == 0 || nanos[phase] != 0) return;
            nanos[phase] = System.nanoTime();
            steps[phase] = step;
        }

        void guestRead(Board board) {
            if (board.touch != null && nanos[CONTACT_DOWN] != 0) note(MAIN_DOWN, board.main.steps);
            else if (nanos[CONTACT_UP] != 0) note(MAIN_UP, board.main.steps);
        }

        void observe(Board board) {
            if (id == 0) {
                if (bootWords != board.display.writes) {
                    bootWords = board.display.writes;
                    bootLastNanos = System.nanoTime();
                    bootLastSteps = board.sub.steps;
                    if (bootFirstNanos == 0) {
                        bootFirstNanos = bootLastNanos;
                        bootFirstSteps = bootLastSteps;
                    }
                }
                return;
            }
            ConsolePackets link = board.consolePackets;
            if (nanos[WIRE_START] == 0 && link.nativeAcks > acks && (samePage || link.nativeView[0] != page)) {
                nanos[WIRE_START] = link.nativeWireStartedNanos;
                nanos[WIRE_ACK] = link.nativeWireAckNanos;
            }
            if (board.display.writes == lastWords) return;
            note(LCD_FIRST, board.sub.steps);
            nanos[LCD_LAST] = System.nanoTime();
            steps[LCD_LAST] = board.sub.steps;
            lastWords = board.display.writes;
        }

        void imagePublished(Board board) {
            if (nanos[LCD_FIRST] != 0) {
                nanos[PNG] = System.nanoTime();
                steps[PNG] = board.sub.steps;
            }
        }

        String status() {
            return ",\"touch_latency\":{\"id\":" + id + ",\"x\":" + x + ",\"y\":" + y
                + ",\"words_before\":" + words + ",\"nanos\":" + Arrays.toString(nanos)
                + ",\"steps\":" + Arrays.toString(steps) + "}"
                + ",\"boot_lcd_trace\":[" + bootFirstNanos + "," + bootLastNanos + "," + bootFirstSteps + ","
                + bootLastSteps + "," + bootWords + "]";
        }
    }

    static class LiveSession implements AutoCloseable {
        static final long MINIMUM_KEY_HOLD = 2400000;
        static final long MINIMUM_TOUCH_HOLD = 3200000;
        static final long TOUCH_GAP = 400000;
        static final long POWER_HOLD = 9500000;
        // A longer assertion crosses the stock shutdown routine's restart threshold.
        static final long POWER_OFF_HOLD = 15000000;
        final Path directory;
        final RandomAccessFile input;
        final EnumMap<Key, Long> earliestRelease = new EnumMap<>(Key.class);
        final EnumMap<Key, Long> pendingRelease = new EnumMap<>(Key.class);
        final ArrayDeque<TouchContact> touchQueue = new ArrayDeque<>();
        TouchContact hostTouch;
        TouchContact activeTouch;
        long lastFrameWrites;
        long nextPoll;
        long nextInputPoll;
        long releasePowerAt = -1;
        long lastPressIrq = -1;
        long touchReleaseAt;
        long nextTouchAt;
        boolean powerTransition;
        boolean paused;
        boolean quit;
        long pauseAtMainStep = -1;
        String accessorySampleSequence;
        int accessorySampleCenter;

        static final class TouchContact {
            TouchPoint point;
            boolean released;

            TouchContact(TouchPoint point) {
                this.point = point;
            }
        }

        LiveSession(Path directory) throws IOException {
            this.directory = directory;
            input = new RandomAccessFile(directory.resolve("keys.txt").toFile(), "r");
        }

        void poll(Board board) throws IOException {
            if (board.eeprom.stopRequested) {
                quit = true;
                return;
            }
            if (board.foundryPacket != null) board.foundryPacket.refresh(board);
            if (board.foundryDmr != null) board.foundryDmr.refresh(board);
            String line;
            while ((line = input.readLine()) != null) {
                String[] fields = line.trim().split(" ");
                if (fields.length == 3 && fields[0].equals("session") && fields[1].equals("run-to")) {
                    if (paused) {
                        try {
                            long step = Long.parseLong(fields[2]);
                            if (step > board.main.steps) {
                                pauseAtMainStep = step;
                                paused = false;
                            }
                        } catch (NumberFormatException ignored) {
                            // A malformed debugger command leaves the paused session unchanged.
                        }
                    }
                    continue;
                }
                if (board.bootProbe && board.console && line.equals("FAULT SNAPSHOT_ACK once")) {
                    board.consolePackets.armNativeAckDrop();
                    continue;
                }
                if (board.bootProbe && board.console && fields.length == 3 && fields[0].equals("FAULT")
                    && fields[1].equals("SNAPSHOT_ACK") && fields[2].matches("hold|release")) {
                    board.consolePackets.holdNativeAck = fields[2].equals("hold");
                    continue;
                }
                if (board.bootProbe && board.console && fields.length == 3 && fields[0].equals("FAULT")
                    && fields[2].equals("once") && fields[1].matches("COMPACT_XOR|COMPACT_LENGTH|PACKED_RUN")) {
                    board.consolePackets.compactFault = switch (fields[1]) {
                        case "COMPACT_XOR" -> 1;
                        case "COMPACT_LENGTH" -> 2;
                        default -> 3;
                    };
                    continue;
                }
                if (fields[0].equals("RF")) {
                    setDetector(board, fields);
                    continue;
                }
                if (board.console && fields[0].equals("LOCK")) {
                    if (fields.length == 3 && (fields[1].equals("A") || fields[1].equals("B"))) {
                        if (fields[2].equals("fail") || fields[2].equals("auto")) {
                            board.receivePll.chips[Receiver.valueOf(fields[1]).ordinal()].holdUnlocked =
                                fields[2].equals("fail");
                            if (board.receiveTonePins != null && fields[2].equals("fail"))
                                board.receiveTonePins.invalidate(Receiver.valueOf(fields[1]));
                            if (board.foundryDmr != null && fields[2].equals("fail"))
                                board.foundryDmr.invalidate(Receiver.valueOf(fields[1]));
                            if (board.foundryPacket != null && fields[2].equals("fail"))
                                board.foundryPacket.gap(Receiver.valueOf(fields[1]));
                        }
                    }
                    continue;
                }
                if (board.console && fields[0].equals("SIGNAL")) {
                    setAdditionalSignal(board, fields);
                    continue;
                }
                if (board.foundryPacket != null && fields[0].equals("PACKET")) {
                    packetFixture(board, fields);
                    continue;
                }
                if (board.bootProbe && board.console && fields[0].equals("SCANCONFIG")) {
                    scanConfigFixture(board, fields);
                    continue;
                }
                if (board.bootProbe && fields[0].equals("BATTERY")) {
                    batteryFixture(board, fields);
                    continue;
                }
                if (board.console && fields[0].equals("BTWRITE")) {
                    if (fields.length >= 3 && fields[2].matches("[0-9]+")) {
                        GuestBluetoothSessions guest = board.guestBluetooth;
                        String answer = "unavailable";
                        if (guest != null && guest.channelWrite != null) {
                            try {
                                answer = guest.channelWrite.command(fields, guest.subscribedPhone());
                            } catch (IllegalArgumentException invalid) {
                                answer = "invalid";
                            }
                        }
                        fixtureReply("btwrite-probe", fields[2], answer);
                    }
                    continue;
                }
                if (board.console && fields[0].equals("BTTUNE")) {
                    if (fields.length >= 3 && fields[2].matches("[0-9]+")) {
                        GuestBluetoothSessions guest = board.guestBluetooth;
                        String answer = "unavailable";
                        if (guest != null && guest.liveTune != null) {
                            try {
                                answer = fields[1].equals("stage-retire-claim") && !board.bootProbe
                                    ? "invalid" : guest.liveTune.command(fields, guest.subscribedPhone());
                            } catch (IllegalArgumentException invalid) {
                                answer = "invalid";
                            }
                        }
                        fixtureReply("bttune-probe", fields[2], answer);
                    }
                    continue;
                }
                if (board.console && fields[0].equals("KISSRX")) {
                    kissIngressFixture(board, fields);
                    continue;
                }
                if (board.console && fields[0].equals("KISSPEER")) {
                    if (fields.length >= 3 && fields[2].matches("[0-9]+")) {
                        String answer = "unavailable";
                        if (board.foundryPacket != null) {
                            try {
                                answer = board.foundryPacket.kissPeer(fields);
                            } catch (IllegalArgumentException invalid) {
                                answer = "invalid";
                            }
                        }
                        fixtureReply("kisspeer-probe", fields[2], answer);
                    }
                    continue;
                }
                if (board.console && fields[0].equals("BTSESSION")) {
                    bluetoothSessionFixture(board, fields);
                    continue;
                }
                if (board.console && fields[0].equals("TONE")) {
                    toneFixture(board, fields);
                    continue;
                }
                if (board.console && fields[0].equals("DMR")) {
                    dmrFixture(board, fields);
                    continue;
                }
                if (board.console && fields[0].equals("DMRBURST")) {
                    if (fields.length >= 3 && fields[2].matches("[0-9]+")) {
                        String answer = "unavailable";
                        if (board.nativeDmrBurst != null) {
                            try {
                                answer = board.nativeDmrBurst.command(board, fields);
                            } catch (IllegalArgumentException invalid) {
                                answer = "invalid";
                            }
                        }
                        fixtureReply("dmrburst-probe", fields[2], answer);
                    }
                    continue;
                }
                if (board.console && fields[0].equals("DMRCALL")) {
                    dmrCallFixture(board, fields);
                    continue;
                }
                if (board.console && fields[0].equals("ACCESSORY")) {
                    accessoryFixture(board, fields);
                    continue;
                }
                if (fields[0].equals("RXGAIN")) {
                    if (fields.length >= 3 && fields[2].matches("[0-9]+")) {
                        String answer = "unavailable";
                        if (board.receiveGain != null) {
                            answer = "invalid";
                            if (fields.length == 3 && fields[1].equals("status")) answer = board.receiveGain.status();
                            if (fields.length == 3 && fields[1].equals("pins")) answer = board.receiveGain.pins();
                            if (fields.length == 4 && fields[1].equals("bus") && fields[3].matches("idle|rtc|reset")) {
                                board.receiveGain.sharedBus(fields[3]);
                                answer = "ok";
                            }
                        }
                        fixtureReply("rxgain-probe", fields[2], answer);
                    }
                    continue;
                }
                if (board.console && fields[0].equals("DETECTORADC")) {
                    if (fields.length >= 3 && fields[2].matches("[0-9]+")) {
                        var bus = board.main.bus;
                        String answer = "unavailable";
                        if (bus.detectorAdcProbe) {
                            answer = "invalid";
                            if (fields[1].equals("hold") && fields.length == 4 && fields[3].matches("[2-5]")) {
                                bus.heldDetectorAdc = Integer.parseInt(fields[3]);
                                answer = "ok";
                            } else if (fields[1].equals("release") && fields.length == 3) {
                                bus.heldDetectorAdc = -1;
                                answer = "ok";
                            } else if (fields[1].equals("status") && fields.length == 3) {
                                answer = bus.heldDetectorAdc + " " + bus.omittedDetectorConversions;
                            }
                        }
                        fixtureReply("detectoradc-probe", fields[2], answer);
                    }
                    continue;
                }
                if (board.console && fields[0].equals("HUNTDIAG")) {
                    if (fields.length >= 3 && fields[2].matches("[0-9]+")) {
                        var bus = board.main.bus;
                        String answer = "unavailable";
                        if (bus.huntDiagnostics != null) {
                            answer = "invalid";
                            if (fields[1].equals("fail") && fields.length == 3) {
                                bus.huntDiagnostics.failAfter = 0;
                                answer = "ok";
                            } else if (fields[1].equals("fail-after") && fields.length == 4
                                && fields[3].matches("[0-8]")) {
                                bus.huntDiagnostics.failAfter = Integer.parseInt(fields[3]);
                                answer = "ok";
                            } else if (fields[1].equals("gap") && fields.length == 4
                                && fields[3].matches("[0-9]{1,3}") && bus.mainTpu4 != null) {
                                bus.mainTpu4.advance(Long.parseLong(fields[3]) * 15625 / 1000);
                                answer = "ok";
                            } else if (fields[1].equals("raw-gap") && fields.length == 4
                                && fields[3].matches("[1-9][0-9]{0,2}") && bus.mainTpu4 != null && bus.mainTpu3 != null) {
                                bus.mainTpu3.armRawGap(bus, Integer.parseInt(fields[3]) * 15625 / 1000);
                                answer = "ok";
                            }
                        }
                        fixtureReply("huntdiag-probe", fields[2], answer);
                    }
                    continue;
                }
                if (board.console && fields[0].equals("EEPROM")) {
                    if (fields.length >= 3 && fields[2].matches("[0-9]+"))
                        fixtureReply("eeprom-probe", fields[2], board.eeprom.fault(fields));
                    continue;
                }
                if (fields[0].equals("SATTRACK")) {
                    if (fields.length >= 3 && fields[2].matches("[0-9]+")) {
                        String answer = board.satelliteTracking == null ? "unavailable"
                            : board.satelliteTracking.command(fields, board.main.steps);
                        fixtureReply("sattrack-probe", fields[2], answer);
                    }
                    continue;
                }
                if (fields[0].equals("PTTSIM")) {
                    if (fields.length >= 3 && fields[2].matches("[0-9]+")) {
                        String result = board.simulatedPtt == null ? "unavailable"
                            : board.simulatedPtt.command(fields, board.main.steps);
                        fixtureReply("pttsim-probe", fields[2], result);
                    }
                    continue;
                }
                if (board.console && fields[0].equals("BTPTT")) {
                    headsetPttFixture(board, fields);
                    continue;
                }
                if (fields[0].equals("BROADCAST")) {
                    if (fields.length >= 3 && fields[2].matches("[0-9]+")) {
                        String answer = board.broadcast == null ? "unavailable"
                            : fields[1].equals("pins") && fields.length == 3
                                ? board.broadcast.pinsStatus(board.main.bus) : board.broadcast.command(fields, board.main.steps);
                        fixtureReply("broadcast-probe", fields[2], answer);
                    }
                    continue;
                }
                if (fields[0].equals("WIDEBAND")) {
                    if (fields.length >= 3 && fields[2].matches("[0-9]+")) {
                        String answer = "unavailable";
                        if (board.wideband != null) {
                            try {
                                if (fields[1].equals("pcm") && board.widebandPcm && fields.length == 9
                                    && fields[8].matches("[A-Za-z0-9][A-Za-z0-9_-]*\\.pcm")) {
                                    Path path = directory.resolve(fields[8]);
                                    int rate = Integer.parseInt(fields[7]);
                                    if ((rate == 24000 || rate == 48000)
                                        && Files.isRegularFile(path, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                                        try (var input = Files.newInputStream(path)) {
                                            answer = board.wideband.loadPcm(Receiver.valueOf(fields[3]).ordinal(),
                                                Integer.parseUnsignedInt(fields[4]), Integer.parseInt(fields[5]),
                                                Integer.parseInt(fields[6]), rate, input.readNBytes(rate * 20 + 1));
                                        }
                                    } else answer = "invalid";
                                } else if (board.bootProbe && fields[1].equals("withdraw-owner") && fields.length == 4) {
                                    var channel = board.wideband.channels[Receiver.valueOf(fields[3]).ordinal()];
                                    channel.ownsPlayback = false;
                                    channel.retirePcm();
                                    answer = "ok";
                                } else if (board.bootProbe && fields[1].equals("reject") && fields.length == 5) {
                                    var channel = board.wideband.channels[Receiver.valueOf(fields[3]).ordinal()];
                                    int token = Integer.parseUnsignedInt(fields[4]);
                                    if (channel.request == token && channel.ownsPlayback) {
                                        channel.status = WidebandReceive.READY | WidebandReceive.REJECTED;
                                        channel.retirePcm();
                                        answer = "ok";
                                    } else answer = "stale";
                                } else answer = board.wideband.command(fields, board.main.steps);
                            } catch (IllegalArgumentException invalid) {
                                answer = "invalid";
                            }
                        }
                        fixtureReply("wideband-probe", fields[2], answer);
                    }
                    continue;
                }
                if (fields[0].equals("DEC_DRAIN") && fields.length == 3 && fields[2].matches("[0-9]+")) {
                    var probe = board.main.bus.decoderDrainProbe;
                    String answer = "unavailable";
                    if (probe != null) {
                        answer = switch (fields[1]) {
                            case "reset" -> {
                                probe.reset(board.main.bus);
                                yield "ok";
                            }
                            case "status" -> probe.status(board.main.steps);
                            default -> "invalid";
                        };
                    }
                    fixtureReply("dec_drain-probe", fields[2], answer);
                    continue;
                }
                if (fields[0].equals("SCI4")) {
                    if (fields.length >= 3 && fields[2].matches("[0-9]+")) {
                        String answer = "unavailable";
                        if (board.runtimeSerial != null) {
                            try {
                                answer = board.runtimeSerial.command(fields);
                                if (fields[1].equals("detach") && answer.equals("ok")
                                    && board.foundryPacket != null && board.foundryPacket.wired != null) {
                                    board.foundryPacket.wired.retire();
                                }
                            } catch (IllegalArgumentException invalid) {
                                answer = "invalid";
                            }
                        }
                        fixtureReply("sci4-probe", fields[2], answer);
                    }
                    continue;
                }
                if (fields[0].equals("TOUCH")) {
                    if (fields.length == 2 && fields[1].equals("measure") && board.touchLatency != null) {
                        board.touchLatency.begin(board, new TouchPoint(-1, -1));
                        continue;
                    }
                    if (fields.length == 3 && fields[1].equals("clock") && fields[2].matches("[0-9]+")
                        && board.touchLatency != null) {
                        fixtureReply("touch-probe", fields[2], Long.toString(System.nanoTime()));
                        continue;
                    }
                    if (fields.length == 3 && fields[1].equals("contact") && fields[2].matches("[0-9]+")) {
                        // The next host poll sees the contact committed by the input update below.
                        String answer = board.touchContactEnabled
                            ? String.format("%08x", board.touchContact()) : "unavailable";
                        fixtureReply("touch-probe", fields[2], answer);
                        continue;
                    }
                    if (fields.length == 2 && fields[1].equals("cancel")) {
                        if (board.touchContactEnabled &&
                            (activeTouch != null || hostTouch != null || !touchQueue.isEmpty())) {
                            board.touchContactCancelled = true;
                        }
                        if (board.releaseSampledContact && activeTouch != null && board.touchContactSampled)
                            board.touchContactAwaitingOpen = true;
                        activeTouch = hostTouch = null;
                        board.touch = null;
                        touchQueue.clear();
                        board.touchTaps.clear();
                        if (board.touchLatency != null) board.touchLatency.note(TouchLatency.CONTACT_UP, board.sub.steps);
                        continue;
                    }
                    if (fields.length == 3) {
                        int x = Integer.parseInt(fields[1]);
                        int y = Integer.parseInt(fields[2]);
                        if (x >= 0 && x < Tft.WIDTH && y >= 0 && y < Tft.HEIGHT) {
                            TouchPoint point = new TouchPoint(x, y);
                            if (hostTouch != null) {
                                hostTouch.point = point;
                            } else if (touchQueue.size() < 32) {
                                hostTouch = new TouchContact(point);
                                touchQueue.add(hostTouch);
                                if (board.touchLatency != null) board.touchLatency.begin(board, point);
                            }
                        }
                    } else if (fields.length == 2 && fields[1].equals("up") && hostTouch != null) {
                        hostTouch.released = true;
                        hostTouch = null;
                        if (board.touchLatency != null) board.touchLatency.note(TouchLatency.HOST_UP, board.main.steps);
                    }
                    continue;
                }
                if (fields.length != 2) continue;
                if (fields[0].equals("session")) {
                    if (fields[1].equals("pause") || fields[1].equals("resume")) {
                        paused = fields[1].equals("pause");
                        pauseAtMainStep = -1;
                    }
                    if (fields[1].equals("stop")) quit = true;
                    continue;
                }
                if (fields[0].equals("DIAL") || fields[0].equals("VOL")) {
                    if (board.encoderTurns.size() < 32 && (fields[1].equals("+") || fields[1].equals("-"))) {
                        board.encoderTurns.add(new EncoderTurn(Encoder.valueOf(fields[0]), fields[1].equals("+")));
                    }
                    continue;
                }
                Key key = Key.valueOf(fields[0]);
                if (key == Key.POWER && fields[1].equals("hold") && !powerTransition) {
                    board.key(key, true);
                    lastPressIrq = board.powerInterrupts;
                    powerTransition = true;
                    if (!board.main.sleeping && !board.powerPending) {
                        releasePowerAt = board.main.steps + POWER_OFF_HOLD;
                    }
                } else if (fields[1].equals("down")) {
                    pendingRelease.remove(key);
                    earliestRelease.put(key, board.main.steps + MINIMUM_KEY_HOLD);
                    board.key(key, true);
                } else if (fields[1].equals("up")) {
                    Long releaseAt = earliestRelease.remove(key);
                    if (releaseAt != null) pendingRelease.put(key, releaseAt);
                    else if (!pendingRelease.containsKey(key) && board.keys.contains(key)) board.key(key, false);
                }
            }
            pendingRelease.entrySet().removeIf(entry -> {
                if (entry.getValue() > board.main.steps && !board.main.sleeping) return false;
                board.key(entry.getKey(), false);
                return true;
            });
            if (activeTouch != null && activeTouch.released && (board.sub.steps >= touchReleaseAt
                || board.releaseSampledContact && board.touchContactSampled)) {
                if (board.releaseSampledContact && board.touchContactSampled) board.touchContactAwaitingOpen = true;
                activeTouch = null;
                nextTouchAt = board.sub.steps + TOUCH_GAP;
                if (board.touchLatency != null) board.touchLatency.note(TouchLatency.CONTACT_UP, board.sub.steps);
            }
            if (activeTouch == null && (!board.touchContactAwaitingOpen || board.main.sleeping)
                && board.sub.steps >= nextTouchAt && !touchQueue.isEmpty()) {
                activeTouch = touchQueue.removeFirst();
                if (board.touchContactEnabled) board.touchContactSequence++;
                board.touchContactSampled = false;
                board.touchContactCancelled = false;
                if (board.console && board.touchTaps.size() < 32) board.touchTaps.add(activeTouch.point);
                touchReleaseAt = board.sub.steps + MINIMUM_TOUCH_HOLD;
                if (board.touchLatency != null) board.touchLatency.note(TouchLatency.CONTACT_DOWN, board.sub.steps);
            }
            board.touch = activeTouch == null ? null : activeTouch.point;
            if (powerTransition && releasePowerAt < 0 && board.powerInterrupts > lastPressIrq) {
                releasePowerAt = board.main.steps + POWER_HOLD;
            }
            if (releasePowerAt >= 0 && (board.main.sleeping || board.main.steps >= releasePowerAt)) {
                board.key(Key.POWER, false);
                releasePowerAt = -1;
                powerTransition = false;
            }
        }

        private void batteryFixture(Board board, String[] fields) throws IOException {
            if (fields.length < 3 || !fields[2].matches("[0-9]+")) return;
            String answer;
            try {
                if (fields[1].equals("set") && fields.length == 4) {
                    board.supplySample = supplyProfile(fields[3]);
                    answer = "ok";
                } else if (fields[1].equals("observe") && fields.length == 3) {
                    var bus = board.main.bus;
                    answer = bus.raw(0xffffa0) + " " + (bus.raw(0xffff90) << 8 | bus.raw(0xffff91));
                } else {
                    return;
                }
            } catch (IllegalArgumentException error) {
                answer = "invalid";
            }
            fixtureReply("battery-probe", fields[2], answer);
        }

        private void scanConfigFixture(Board board, String[] fields) throws IOException {
            if (fields.length < 3 || !fields[2].matches("[0-9]+")) return;
            var bus = board.main.bus;
            String answer;
            try {
                switch (fields[1]) {
                    case "set" -> {
                        if (fields.length != 5) return;
                        int dwell = Integer.parseInt(fields[3]);
                        int delay = Integer.parseInt(fields[4]);
                        if (dwell < 0 || dwell > 65535 || delay < 0 || delay > 65535) return;
                        bus.writeScalar(SIM_SCAN_CONFIG, 4, dwell << 16 | delay);
                        answer = Long.toString(bus.readScalar(SIM_SCAN_CONFIG, 4));
                    }
                    case "get" -> answer = bus.readScalar(SIM_SCAN_CONFIG, 4) + " " +
                        bus.readScalar(SIM_SCAN_ACTIVE_CONFIG, 4);
                    case "slots" -> {
                        if (fields.length == 4) bus.writeScalar(SIM_SCAN_SLOTS, 4, Integer.parseUnsignedInt(fields[3]));
                        else if (fields.length != 3) return;
                        answer = Long.toString(bus.readScalar(SIM_SCAN_SLOTS, 4));
                    }
                    case "stops" -> answer = board.foundryScan == null ? "0" : Long.toString(board.foundryScan.stops);
                    case "event" -> {
                        if (fields.length != 7 || board.foundryScan == null) return;
                        int now = Integer.parseUnsignedInt(fields[3]);
                        int action = Integer.parseInt(fields[4]);
                        int memory = Integer.parseInt(fields[5]);
                        int flags = Integer.parseInt(fields[6]);
                        board.foundryScan.testClock = now;
                        try {
                            bus.writeScalar(SIM_FOUNDRY_SCAN_EVENT, 4, action << 24 | memory << 16 | flags);
                        } finally {
                            board.foundryScan.testClock = null;
                        }
                        answer = Long.toString(bus.readScalar(SIM_FOUNDRY_SCAN_VIEW, 1));
                    }
                    default -> { return; }
                }
            } catch (IllegalArgumentException error) {
                answer = "invalid";
            }
            fixtureReply("scanconfig-probe", fields[2], answer);
        }

        private void bluetoothSessionFixture(Board board, String[] fields) throws IOException {
            if (fields.length < 3 || !fields[2].matches("[0-9]+")) return;
            var fixture = board.guestBluetooth;
            var bus = board.main.bus;
            String answer = "unavailable";
            try {
                if (fields[1].equals("status") && fields.length == 3) {
                    answer = bus.readScalar(SIM_BT_SESSION, 1) + " " + bus.readScalar(SIM_BT_SESSION + 1, 1)
                        + " " + bus.readScalar(SIM_BT_SESSION + 4, 4) + " " + bus.readScalar(SIM_BT_SESSION + 8, 4)
                        + " " + bus.readScalar(SIM_BT_SESSION + 12, 1) + " " + bus.readScalar(SIM_BT_SESSION + 13, 1);
                } else if (fields[1].equals("capacity") && fields.length == 3) {
                    answer = Long.toString(bus.readScalar(SIM_BT_SESSION + 14, 1));
                } else if (fixture != null && board.bootProbe && fields.length == 3) {
                    answer = switch (fields[1]) {
                        case "phone-reset" -> fixture.resetPhone(board) ? "ok" : "invalid";
                        case "phone-restore" -> fixture.restorePhone() ? "ok" : "invalid";
                        case "legacy-capacity" -> {
                            fixture.legacyReportsCapacity = true;
                            yield "ok";
                        }
                        case "capacity-writes" -> Arrays.deepToString(fixture.capacityWrites.toArray());
                        case "read-accepted" -> Long.toString(bus.readScalar(SIM_BT_SESSION + 24, 4));
                        default -> "invalid";
                    };
                } else if (fixture != null && fields.length >= 4) {
                    switch (fields[1]) {
                        case "guest" -> {
                            if (fields.length != 5 || !fields[3].matches("phone|headset")) return;
                            bus.writeScalar(SIM_BT_SESSION + (fields[3].equals("headset") ? 3 : 2), 1,
                                Integer.parseInt(fields[4]));
                            answer = "ok";
                        }
                        case "peer" -> {
                            if (fields.length != 6 || !fields[3].matches("phone|headset")) return;
                            answer = fixture.peer(board, fields[3].equals("headset"),
                                Integer.parseUnsignedInt(fields[4]), fields[5]);
                        }
                        case "read" -> {
                            if (fields.length != 5) return;
                            answer = fixture.request(Integer.parseUnsignedInt(fields[3]), Integer.parseInt(fields[4]));
                        }
                        case "take" -> answer = fixture.take(Integer.parseUnsignedInt(fields[3]));
                        default -> { return; }
                    }
                }
            } catch (IllegalArgumentException error) {
                answer = "invalid";
            }
            fixtureReply("btsession-probe", fields[2], answer);
        }

        private void toneFixture(Board board, String[] fields) throws IOException {
            if (fields.length < 3 || !fields[2].matches("[0-9]+")) return;
            var fixture = board.receiveTonePins;
            String answer = "unavailable";
            try {
                if (fixture != null) {
                    if (fields[1].equals("probe") && fields.length == 3) {
                        long port = board.main.bus.readScalar(0xffff40, 1);
                        answer = board.main.steps + " " + port;
                    } else if (fields[1].equals("off") && fields.length == 4) {
                        fixture.invalidate(Receiver.valueOf(fields[3]));
                        answer = "ok";
                    } else if (fields[1].equals("station-off") && fields.length == 4) {
                        fixture.removeStation(Receiver.valueOf(fields[3]));
                        answer = "ok";
                    } else {
                        boolean transientInput = fields[1].equals("load") && fields.length == 5;
                        boolean externalInput = fields[1].equals("station") && fields.length == 6;
                        if ((transientInput || externalInput)
                                && fields[fields.length - 1].matches("[a-zA-Z0-9][a-zA-Z0-9_-]*\\.logic")) {
                            Path recording = directory.resolve(fields[fields.length - 1]);
                            try (var input = Files.newInputStream(recording, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                                Receiver receiver = Receiver.valueOf(fields[3]);
                                byte[] levels = input.readNBytes(ReceiveTonePins.SAMPLES_LIMIT + 1);
                                long start = transientInput ? fixture.load(board, receiver, levels)
                                    : fixture.station(board, receiver, Integer.parseInt(fields[4]), levels);
                                answer = start < 0 ? "invalid" : start + " " + ReceiveTonePins.STEPS_PER_SAMPLE;
                            }
                        }
                    }
                }
            } catch (IllegalArgumentException | IOException error) {
                answer = "invalid";
            }
            fixtureReply("tone-probe", fields[2], answer);
        }

        private void dmrFixture(Board board, String[] fields) throws IOException {
            if (fields.length < 3 || !fields[2].matches("[0-9]+")) return;
            var bus = board.main.bus;
            String answer;
            try {
                switch (fields[1]) {
                    case "availability" -> {
                        if (!board.bootProbe || fields.length != 4 || !fields[3].matches("on|off")) return;
                        if (board.foundryDmr == null) answer = "unavailable";
                        else {
                            board.foundryDmr.setGuestAvailability(fields[3].equals("on"));
                            answer = "ok";
                        }
                    }
                    case "status" -> answer = Long.toString(bus.readScalar(SIM_DMR_RX, 1));
                    case "peek" -> {
                        long state = bus.readScalar(SIM_DMR_RX, 1);
                        if (state != 1) answer = state == 255 ? "unavailable" : "empty";
                        else {
                            long receiver = bus.readScalar(SIM_DMR_RX + 1, 1);
                            long hz = bus.readScalar(SIM_DMR_RX + 4, 4);
                            long id = bus.readScalar(SIM_DMR_RX + 8, 4);
                            byte[] text = new byte[(int) bus.readScalar(SIM_DMR_RX + 2, 1)];
                            for (int i = 0; i < text.length; i++)
                                text[i] = (byte) bus.readScalar(SIM_DMR_RX_TEXT + i, 1);
                            answer = id + " " + Receiver.values()[(int) receiver] + " " + hz + " "
                                + new String(text, StandardCharsets.US_ASCII);
                        }
                    }
                    case "ack" -> {
                        if (fields.length != 4) return;
                        bus.writeScalar(SIM_DMR_RX_ACK, 4, Long.parseUnsignedLong(fields[3]));
                        answer = Long.toString(bus.readScalar(SIM_DMR_RX_ACK, 4));
                    }
                    case "chain-context" -> {
                        if (fields.length != 4) return;
                        if (!board.dmrPacketInbox || board.foundryDmr == null) answer = "unavailable";
                        else {
                            Receiver receiver = Receiver.valueOf(fields[3]);
                            answer = board.foundryDmr.ready(board, receiver)
                                ? board.frequency(receiver) + " " + board.receiveTunes[receiver.ordinal()]
                                : "unlocked";
                        }
                    }
                    case "chain-text" -> {
                        if (fields.length != 7 || !fields[6].matches("(?:[A-Fa-f0-9]{2}){1,160}")) return;
                        if (!board.dmrPacketInbox || board.foundryDmr == null) answer = "unavailable";
                        else {
                            Receiver receiver = Receiver.valueOf(fields[3]);
                            int frequency = Integer.parseInt(fields[4]);
                            long generation = Long.parseLong(fields[5]);
                            answer = generation > 0 && board.frequency(receiver) == frequency
                                && board.receiveTunes[receiver.ordinal()] == generation
                                ? board.foundryDmr.testText(board, receiver,
                                    java.util.HexFormat.of().parseHex(fields[6])) : "stale";
                        }
                    }
                    case "test-text" -> {
                        if (!board.bootProbe || fields.length != 5 || !fields[4].matches("(?:[A-Fa-f0-9]{2}){1,160}")) return;
                        answer = board.foundryDmr == null ? "unavailable" : board.foundryDmr.testText(board,
                            Receiver.valueOf(fields[3]), java.util.HexFormat.of().parseHex(fields[4]));
                    }
                    case "load" -> {
                        if (fields.length != 5 || !fields[4].matches("[a-zA-Z0-9][a-zA-Z0-9_-]*\\.pcm")) return;
                        if (board.foundryDmr == null) answer = "unavailable";
                        else {
                            Path recording = directory.resolve(fields[4]);
                            answer = Files.isRegularFile(recording, java.nio.file.LinkOption.NOFOLLOW_LINKS)
                                ? board.foundryDmr.recording(board, Receiver.valueOf(fields[3]), recording) : "invalid";
                        }
                    }
                    default -> { return; }
                }
            } catch (IllegalArgumentException | IOException error) {
                answer = "invalid";
            }
            fixtureReply("dmr-probe", fields[2], answer);
        }

        private void dmrCallFixture(Board board, String[] fields) throws IOException {
            if (fields.length < 3 || !fields[2].matches("[0-9]+")) return;
            DmrCallAdmission admission = board.dmrCallAdmission;
            String answer = "unavailable";
            try {
                if (board.bootProbe && fields[1].equals("metadata-read") && fields.length == 5) {
                    int offset = Integer.parseUnsignedInt(fields[4]);
                    long address = DmrCallAdmission.METADATA_BASE
                        + Receiver.valueOf(fields[3]).ordinal() * DmrCallAdmission.STRIDE + offset;
                    answer = offset >= 0 && offset < DmrCallAdmission.STRIDE && (offset & 3) == 0
                        ? Long.toUnsignedString(board.main.bus.readScalar(address, 4)) : "invalid";
                } else if (board.bootProbe && (fields[1].equals("probe-read") || fields[1].equals("probe-write"))) {
                    answer = "invalid";
                    if (fields.length >= 5) {
                        int offset = Integer.parseUnsignedInt(fields[4]);
                        if (offset >= 0 && offset < DmrCallAdmission.STRIDE && (offset & 3) == 0) {
                            long address = DmrCallAdmission.BASE
                                + Receiver.valueOf(fields[3]).ordinal() * DmrCallAdmission.STRIDE + offset;
                            if (fields[1].equals("probe-read") && fields.length == 5) {
                                if (admission != null) admission.readingProbe = true;
                                try {
                                    answer = Long.toUnsignedString(board.main.bus.readScalar(address, 4));
                                } finally {
                                    if (admission != null) admission.readingProbe = false;
                                }
                            } else if (fields[1].equals("probe-write") && fields.length == 6) {
                                board.main.bus.writeScalar(address, 4, Integer.toUnsignedLong(Integer.parseUnsignedInt(fields[5])));
                                answer = "ok";
                            }
                        }
                    }
                } else if (admission != null) {
                    answer = admission.command(board, fields);
                }
            } catch (IllegalArgumentException invalid) {
                answer = "invalid";
            }
            fixtureReply("dmrcall-probe", fields[2], answer);
        }

        private void headsetPttFixture(Board board, String[] fields) throws IOException {
            if (fields.length < 3 || !fields[2].matches("[0-9]+")) return;
            String answer = "unavailable";
            if (board.simulatedPtt != null) {
                try {
                    if (board.bootProbe && fields[1].equals("probe-read") && fields.length == 4
                            && fields[3].matches("0|4|8|12|16")) {
                        answer = Long.toUnsignedString(
                            board.simulatedPtt.readHeadset(SimulatedPtt.HEADSET_BASE + Integer.parseInt(fields[3]), board.main.steps));
                    } else if (board.bootProbe && fields[1].equals("probe-write") && fields.length == 5
                            && fields[3].matches("16|20")) {
                        board.main.bus.writeScalar(SimulatedPtt.HEADSET_BASE + Integer.parseInt(fields[3]), 4,
                            Integer.toUnsignedLong(Integer.parseUnsignedInt(fields[4])));
                        answer = "ok";
                    } else if (board.bootProbe && fields[1].matches("observe-stale|observe-reads")) {
                        answer = board.simulatedPtt.headsetObservation(fields, board.main.steps);
                    } else if (board.bootProbe && fields[1].matches("reconnect-on-ack|reconnect-on-cancel|reconnect-event|reconnect-instructions|release-on-request-read|cancel-writes")) {
                        answer = board.simulatedPtt.headsetReconnectProbe(fields, board);
                    } else {
                        answer = board.simulatedPtt.headsetCommand(fields, board.main.steps);
                    }
                } catch (IllegalArgumentException invalid) {
                    answer = "invalid";
                }
            }
            fixtureReply("btptt-probe", fields[2], answer);
        }

        private void kissIngressFixture(Board board, String[] fields) throws IOException {
            if (fields.length < 3 || !fields[2].matches("[0-9]+")) return;
            KissApplicationIngress ingress = board.foundryPacket == null ? null : board.foundryPacket.activeKissIngress();
            String answer = "unavailable";
            if (ingress != null) {
                try {
                    if (board.bootProbe && fields[1].equals("handoff-arm") && fields.length == 5) {
                        answer = board.foundryPacket.armKissHandoff(fields[3], fields[4]);
                    } else if (board.bootProbe && fields[1].equals("count-handoff-arm") && fields.length == 7) {
                        answer = board.foundryPacket.armKissCountHandoff(fields[3], Integer.parseInt(fields[4]),
                            Long.decode(fields[5]), fields[6]);
                    } else if (board.bootProbe && fields[1].equals("stage-handoff-arm") && fields.length == 8) {
                        answer = board.foundryPacket.armKissStageHandoff(fields[3], Integer.parseInt(fields[4]),
                            Long.decode(fields[5]), Integer.parseInt(fields[6]), fields[7]);
                    } else if (board.bootProbe && fields[1].equals("stage-retired-writes") && fields.length == 3) {
                        answer = Arrays.deepToString(board.foundryPacket.kissRetiredWrites.toArray());
                    } else if (board.bootProbe && fields[1].equals("version-fault-arm") && fields.length == 7) {
                        answer = board.foundryPacket.armKissVersionFault(Long.parseUnsignedLong(fields[3]),
                            Long.decode(fields[4]), Long.decode(fields[5]), Long.parseLong(fields[6]));
                    } else if (board.bootProbe && fields[1].equals("version-fault-state") && fields.length == 3) {
                        answer = board.foundryPacket.kissVersionStep + " " + board.foundryPacket.kissHiddenReadPc;
                    } else if (board.bootProbe && fields[1].equals("version-fault-restore") && fields.length == 3) {
                        board.foundryPacket.kissVersionStep = -1;
                        board.foundryPacket.kissVersionFault = null;
                        board.foundryPacket.kissRecordRetiredWrites = false;
                        answer = "ok";
                    } else if (board.bootProbe && fields[1].equals("stage-duration") && fields.length == 3) {
                        answer = board.foundryPacket.kissStageStart + " " + board.foundryPacket.kissStagePublished;
                    } else if (board.bootProbe && fields[1].equals("result-writes") && fields.length == 3) {
                        answer = board.foundryPacket.kissCountReads + " " + ingress.resultWrites();
                    } else if (board.bootProbe && fields[1].equals("handoff-result") && fields.length == 3) {
                        answer = board.foundryPacket.kissHandoffResult;
                    } else if (board.bootProbe && (fields[1].equals("probe-read") || fields[1].equals("probe-write"))) {
                        answer = "invalid";
                        if (fields.length == 4 || fields.length == 5) {
                            int offset = Integer.parseUnsignedInt(fields[3]);
                            if (offset >= 0 && offset <= 40 && (offset & 3) == 0) {
                                long address = KissApplicationIngress.BASE + offset;
                                if (fields[1].equals("probe-read") && fields.length == 4) {
                                    answer = Long.toUnsignedString(board.main.bus.readScalar(address, 4));
                                } else if (fields[1].equals("probe-write") && fields.length == 5) {
                                    board.main.bus.writeScalar(address, 4, Integer.toUnsignedLong(Integer.parseUnsignedInt(fields[4])));
                                    answer = "ok";
                                }
                            }
                        }
                    } else {
                        answer = board.foundryPacket.identifiedKissPeers ? "unavailable" : ingress.command(fields);
                    }
                } catch (IllegalArgumentException invalid) {
                    answer = "invalid";
                }
            }
            fixtureReply("kissrx-probe", fields[2], answer);
        }

        private void packetFixture(Board board, String[] fields) throws IOException {
            if (fields.length < 3 || !fields[2].matches("[0-9]+")) return;
            RadioFoundryPacket packet = board.foundryPacket;
            packet.refresh(board);
            String answer = "ok";
            try {
                switch (fields[1]) {
                    case "availability" -> {
                        if (!board.bootProbe || fields.length != 4 || !fields[3].matches("on|off")) return;
                        packet.setGuestAvailability(fields[3].equals("on"));
                    }
                    case "arm" -> {
                        if (fields.length != 5) return;
                        if (!fields[4].equals("playback") && !fields[4].equals("independent")) return;
                        answer = Integer.toString(packet.arm(board, Receiver.valueOf(fields[3]), fields[4].equals("playback")));
                    }
                    case "gap" -> {
                        if (fields.length != 4) return;
                        packet.gap(Receiver.valueOf(fields[3]));
                    }
                    case "pcm" -> {
                        if (fields.length != 6 || !fields[5].matches("[a-zA-Z0-9][a-zA-Z0-9_-]*\\.pcm")) return;
                        Path pcm = directory.resolve(fields[5]);
                        if (!Files.isRegularFile(pcm, java.nio.file.LinkOption.NOFOLLOW_LINKS)) return;
                        packet.pcm(Receiver.valueOf(fields[3]), Integer.parseInt(fields[4]), pcm);
                    }
                    case "finish" -> {
                        if (fields.length != 5) return;
                        packet.finish(board, Receiver.valueOf(fields[3]), Integer.parseInt(fields[4]));
                    }
                    case "source-trace-start" -> {
                        if (!board.bootProbe || fields.length != 3) return;
                        packet.sourceWrites.clear();
                        packet.sourceAttempts.clear();
                        Arrays.fill(packet.sourceRejected, 0);
                        packet.recordSourceWrites = true;
                    }
                    case "source-trace" -> {
                        if (!board.bootProbe || fields.length != 3) return;
                        answer = packet.sourceWrites.toString();
                    }
                    case "source-attempts" -> {
                        if (!board.bootProbe || fields.length != 3) return;
                        answer = Arrays.deepToString(packet.sourceAttempts.toArray());
                    }
                    case "source-reject" -> {
                        if (!board.bootProbe || fields.length != 4 || !fields[3].matches("[0-9]|1[0-5]")) return;
                        packet.sourceRejectBits = Integer.parseInt(fields[3]);
                    }
                    case "source-rejected" -> {
                        if (!board.bootProbe || fields.length != 3) return;
                        answer = Arrays.toString(packet.sourceRejected);
                    }
                    case "sweep-peer" -> {
                        if (!board.bootProbe || fields.length != 6 || !fields[3].matches("[12]")) return;
                        packet.probePeer = Receiver.valueOf(fields[4]);
                        packet.probeToken = Integer.parseInt(fields[5]);
                        packet.probeResult = "armed";
                        packet.probeMask = Integer.parseInt(fields[3]);
                    }
                    case "sweep-result" -> {
                        if (!board.bootProbe || fields.length != 3) return;
                        answer = packet.probeResult;
                    }
                    case "sources" -> {
                        if (fields.length != 3 && fields.length != 4) return;
                        var bus = board.main.bus;
                        if (fields.length == 4) {
                            int mask = Integer.parseInt(fields[3]);
                            if (mask < 0 || mask > 255) return;
                            bus.writeScalar(SIM_PACKET_RX_SOURCES, 1, mask);
                        }
                        answer = Long.toString(bus.readScalar(SIM_PACKET_RX_SOURCES, 1));
                    }
                    case "peek" -> {
                        if (fields.length != 3) return;
                        var bus = board.main.bus;
                        if (bus.readScalar(SIM_PACKET_RX, 1) == 1) {
                            long receiver = bus.readScalar(SIM_PACKET_RX + 1, 1);
                            long frequency = bus.readScalar(SIM_PACKET_RX + 4, 4);
                            long id = bus.readScalar(SIM_PACKET_RX + 8, 4);
                            byte[] text = new byte[(int) bus.readScalar(SIM_PACKET_RX + 2, 1)];
                            for (int index = 0; index < text.length; index++)
                                text[index] = (byte) bus.readScalar(SIM_PACKET_RX_TEXT + index, 1);
                            answer = id + " " + Receiver.values()[(int) receiver] + " " + frequency
                                + " " + new String(text, StandardCharsets.US_ASCII);
                        } else answer = "empty";
                    }
                    case "ack" -> {
                        if (fields.length != 4) return;
                        board.main.bus.writeScalar(SIM_PACKET_RX_ACK, 4, Long.parseUnsignedLong(fields[3]));
                        answer = Long.toString(board.main.bus.readScalar(SIM_PACKET_RX_ACK, 4));
                    }
                    case "last-ack" -> {
                        if (fields.length != 3) return;
                        answer = Long.toString(board.main.bus.readScalar(SIM_PACKET_RX_ACK, 4));
                    }
                    case "raw-mode", "raw-peek", "raw-ack", "raw-link" -> {
                        if (packet.wired == null) return;
                        var bus = board.main.bus;
                        long base = WiredPacketQueue.BASE;
                        if (fields[1].equals("raw-link") && fields.length == 3) {
                            answer = Long.toString(bus.readScalar(base + 28, 4));
                        } else if (fields[1].equals("raw-mode") && fields.length == 4 && fields[3].matches("0|1")) {
                            bus.writeScalar(base + 20, 4, Integer.parseInt(fields[3]));
                            answer = Long.toString(bus.readScalar(base + 20, 4));
                        } else if (fields[1].equals("raw-ack") && fields.length == 4) {
                            bus.writeScalar(base + 24, 4, Long.parseUnsignedLong(fields[3]));
                            answer = Long.toString(bus.readScalar(base, 4));
                        } else if (fields[1].equals("raw-peek") && fields.length == 3) {
                            long id = bus.readScalar(base, 4);
                            if (id == 0) answer = "empty";
                            else {
                                long receiver = bus.readScalar(base + 4, 4);
                                long frequency = bus.readScalar(base + 8, 4);
                                long capture = bus.readScalar(base + 16, 4);
                                byte[] bytes = new byte[(int) bus.readScalar(base + 12, 4)];
                                for (int index = 0; index < bytes.length; index++)
                                    bytes[index] = (byte) bus.readScalar(WiredPacketQueue.DATA + index, 1);
                                answer = id + " " + Receiver.values()[(int) receiver] + " " + frequency
                                    + " " + capture + " " + java.util.HexFormat.of().formatHex(bytes);
                            }
                        }
                    }
                    case "kiss-state", "kiss-standalone-state" -> {
                        if (fields.length != 3) return;
                        long address = fields[1].equals("kiss-state") ? SIM_BLE_KISS_STATE : SIM_BLE_KISS_STANDALONE_STATE;
                        answer = Long.toString(board.main.bus.readScalar(address, 1));
                    }
                    case "kiss-connect", "kiss-subscribe", "kiss-disconnect", "kiss-take" -> {
                        if (fields.length != 3 || packet.kiss == null) return;
                        if (packet.identifiedKissPeers) {
                            answer = "unavailable";
                        } else switch (fields[1]) {
                            case "kiss-connect" -> packet.kiss.connect();
                            case "kiss-subscribe" -> packet.kiss.subscribe();
                            case "kiss-disconnect" -> packet.kiss.disconnect();
                            case "kiss-take" -> answer = packet.takeKiss();
                        }
                        packet.activeKissIngress();
                    }
                    case "fault" -> {
                        if (fields.length != 4) return;
                        switch (fields[3]) {
                            case "retire-read" -> packet.retireReadOffset = 4;
                            case "retire-read-16" -> packet.retireReadOffset = 15;
                            case "retire-raw-16" -> {
                                if (packet.wired == null) return;
                                packet.wired.retireOnSixteenthByte = true;
                            }
                            case "reject-ack" -> packet.rejectNextAck = true;
                            case "drop-uart" -> packet.dropNextUartAck = true;
                            case "hold-event" -> packet.holdNextEvent = true;
                            case "off-grid-history" -> packet.offGridHistory = true;
                            default -> { return; }
                        }
                    }
                    case "raw-faults" -> {
                        if (fields.length != 3 || packet.wired == null) return;
                        answer = packet.wired.injectedRetirements + " " + packet.wired.staleAcknowledgements;
                    }
                    case "faults" -> {
                        if (fields.length != 3) return;
                        answer = packet.retiredDuringRead + " " + packet.rejectedAcks + " "
                            + packet.lostUartAcks + " " + packet.identicalUartRetries;
                    }
                    default -> { return; }
                }
            } catch (IllegalArgumentException error) {
                answer = "invalid";
            }
            fixtureReply("packet-probe", fields[2], answer);
        }

        private void accessoryFixture(Board board, String[] fields) throws IOException {
            if (fields.length < 3 || !fields[2].matches("[0-9]+")) return;
            var bus = board.main.bus;
            if (fields[1].equals("status")) {
                fixtureReply("accessory-probe", fields[2], bus.readScalar(SIM_RX_ACCESSORY, 1) + " "
                    + bus.readScalar(SIM_RX_ACCESSORY + 1, 1) + " " + bus.readScalar(SIM_RX_ACCESSORY + 2, 1));
                return;
            }
            if (fields[1].equals("voice-status") && fields.length == 3) {
                long base = SIM_DMR_VOICE;
                fixtureReply("accessory-probe", fields[2], bus.readScalar(base, 1) + " "
                    + bus.readScalar(base + 1, 1) + " " + bus.readScalar(base + 4, 4) + " "
                    + bus.readScalar(base + 8, 4) + " " + bus.readScalar(base + 12, 4));
                return;
            }
            ReceiveAccessory accessory = board.rxAccessory;
            if (accessory == null) return;
            if (board.dmrCallAdmission != null && board.dmrCallAdmission.enabled()
                    && fields[1].matches("voice-start|voice-enqueue|voice-load|voice-end")) {
                fixtureReply("accessory-probe", fields[2], "unavailable");
                return;
            }
            String answer = "ok";
            switch (fields[1]) {
                case "connect" -> accessory.connect();
                case "disconnect" -> accessory.disconnect();
                case "monitor-down" -> accessory.monitor = accessory.connected;
                case "monitor-up" -> accessory.monitor = false;
                case "sample" -> answer = accessory.sample(board);
                case "speaker-sample" -> {
                    if (accessory.voice == null) return;
                    answer = accessory.sample(board, true);
                }
                case "voice-start" -> {
                    if (accessory.voice == null || fields.length != 5 || !fields[3].matches("A|B")
                            || !fields[4].matches("[0-9]{1,9}")) return;
                    answer = Integer.toString(accessory.voice.start(board, Receiver.valueOf(fields[3]),
                        Integer.parseInt(fields[4])));
                }
                case "voice-enqueue" -> {
                    if (accessory.voice == null || fields.length != 7 || !fields[3].matches("[0-9]{1,10}")
                            || !fields[4].matches("A|B") || !fields[5].matches("[0-9]{1,9}")
                            || !fields[6].matches("[a-zA-Z0-9][a-zA-Z0-9_-]*[.]pcm")) return;
                    answer = accessory.voice.enqueue(board, Receiver.valueOf(fields[4]), Integer.parseInt(fields[5]),
                        Integer.parseUnsignedInt(fields[3]), directory.resolve(fields[6]));
                }
                case "voice-end" -> {
                    if (accessory.voice == null || fields.length != 4 || !fields[3].matches("[0-9]{1,10}")) return;
                    if (!accessory.voice.stop(board, Integer.parseUnsignedInt(fields[3]))) answer = "stale";
                }
                case "voice-load" -> {
                    if (accessory.voice == null || fields.length != 5 || !fields[3].matches("[0-9]{1,9}")
                            || !fields[4].matches("[a-zA-Z0-9][a-zA-Z0-9_-]*[.]pcm")) return;
                    if (!accessory.voice.load(board, Integer.parseInt(fields[3]), directory.resolve(fields[4])))
                        answer = "invalid";
                }
                case "trace" -> answer = accessory.statusReads[0] + " " + accessory.statusReads[1] + " "
                    + accessory.statusReads[2] + " " + accessory.statusWrites;
                case "load-a", "load-b" -> {
                    boolean a = fields[1].equals("load-a");
                    if (!accessory.load(a ? Receiver.A : Receiver.B, directory.resolve(a ? "receive-a.pcm" : "receive-b.pcm")))
                        answer = "invalid";
                }
                case "seek" -> {
                    if (fields.length != 4 || !fields[3].matches("[0-9]{1,4}")) return;
                    int offset = Integer.parseInt(fields[3]);
                    if (offset >= 8000) return;
                    accessory.sampleOffset = offset;
                }
                case "sample-away" -> {
                    if (fields.length != 4 || !fields[3].matches("[0-9]{1,9}")) return;
                    accessorySampleCenter = Integer.parseInt(fields[3]);
                    accessorySampleSequence = fields[2];
                    return;
                }
                default -> { return; }
            }
            fixtureReply("accessory-probe", fields[2], answer);
        }

        void captureAccessoryAway(Board board) throws IOException {
            if (accessorySampleSequence == null || board.frequency(Receiver.A) == accessorySampleCenter
                    || board.frequency(Receiver.A) == 0) return;
            fixtureReply("accessory-probe", accessorySampleSequence, board.rxAccessory.sample(board));
            accessorySampleSequence = null;
        }

        private void fixtureReply(String name, String sequence, String answer) throws IOException {
            Path next = directory.resolve(name + ".next");
            Files.writeString(next, sequence + " " + answer + "\n");
            Files.move(next, directory.resolve(name + ".txt"),
                StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        }

        private void setAdditionalSignal(Board board, String[] fields) {
            if (fields.length != 3 && fields.length != 5) return;
            try {
                Receiver receiver = Receiver.valueOf(fields[1]);
                Map<Integer, DetectorInput> signals = board.fixtureSignals.get(receiver);
                if (fields.length == 3) {
                    if (fields[2].equals("off")) {
                        signals.clear();
                        if (board.receiveTonePins != null) board.receiveTonePins.carrierChanged(board, receiver);
                    }
                    return;
                }
                int hz = Integer.parseInt(fields[2]);
                if (supportedPllFrequency(hz)) {
                    signals.put(hz, new DetectorInput(Integer.parseInt(fields[3]), Integer.parseInt(fields[4]), hz));
                    if (board.receiveTonePins != null) board.receiveTonePins.carrierChanged(board, receiver);
                }
            } catch (IllegalArgumentException error) {
                System.err.println("Ignoring invalid additional RF samples: " + error.getMessage());
            }
        }

        private void setDetector(Board board, String[] fields) {
            if (fields.length < 3 || fields.length > 5) return;
            try {
                Receiver band = Receiver.valueOf(fields[1]);
                if (fields.length == 3) {
                    if (fields[2].equals("off")) {
                        board.detectors.remove(band);
                        if (board.receiveTonePins != null) board.receiveTonePins.carrierChanged(board, band);
                    }
                    return;
                }
                if (fields.length == 5 && !board.receiveTuning) {
                    throw new IllegalArgumentException("Frequency-scoped carriers require FT3DR_RX_TUNING=1, pll, or console");
                }
                int frequencyHz = fields.length == 5 ? Integer.parseInt(fields[2]) : 0;
                if (fields.length == 5 && !(board.receivePll != null
                        ? supportedPllFrequency(frequencyHz) : supportedReceiveFrequency(frequencyHz))) {
                    throw new IllegalArgumentException("Carrier frequency is outside the simulated receive bands");
                }
                int rssiIndex = fields.length - 2;
                board.detectors.put(band, new DetectorInput(Integer.parseInt(fields[rssiIndex]),
                    Integer.parseInt(fields[rssiIndex + 1]), frequencyHz));
                if (board.receiveTonePins != null) board.receiveTonePins.carrierChanged(board, band);
            } catch (IllegalArgumentException error) {
                System.err.println("Ignoring invalid RF samples: " + error.getMessage());
            }
        }

        void publish(Board board, long cycle) throws IOException {
            if (board.display.writes != lastFrameWrites) {
                board.display.writeFrame(directory.resolve("lcd.png"));
                lastFrameWrites = board.display.writes;
                if (board.touchLatency != null) board.touchLatency.imagePublished(board);
            }
            board.beeper.publish(directory, false);
            String state = String.format("""
                {"cycle":%d,"main_pc":"%08X","sub_pc":"%08X","main_steps":%d,"sub_steps":%d,
                "standby":%b,"paused":%b,"main_fault":%b,"sub_fault":%b,"lcd_on":%b,
                "lcd_writes":%d,"lcd_memory_writes":%d,"lcd_display_off":%d,"lcd_clipped":%d,"lcd_state":%d,"main_tx":%d,"sub_tx":%d,"power_irq":%d,"power_held":%b,
                "sampled_keys":%d,"touch_scans":%d,"touch_x":%d,"touch_y":%d,"encoder_irq":%d,
                "rf_a":%d,"rf_b":%d,"rf_adc":%d,"rf_audio":%d,"beep_sequence":%d,
                "rx_tuning":%b,"rx_a_hz":%d,"rx_b_hz":%d,"rx_a_tunes":%d,"rx_b_tunes":%d,"rx_audio_gate":%b,
                "rf_a_source_hz":%d,"rf_b_source_hz":%d,"rf_a_received":%d,"rf_b_received":%d%s}
                """, cycle, board.main.pc(), board.sub.pc(), board.main.steps, board.sub.steps,
                board.main.sleeping, paused, board.main.fault != null, board.sub.fault != null, board.display.displayOn,
                board.display.writes, board.display.commands.getOrDefault(0x2c, 0L),
                board.display.commands.getOrDefault(0x28, 0L), board.display.clipped, board.sub.bus.raw(0x8c4c), board.mainTx, board.subTx, board.powerInterrupts,
                powerTransition, board.keySamples.size(), board.touchScans,
                board.sub.bus.readWord(0x124ea, 2), board.sub.bus.readWord(0x124ec, 2), board.encoderInterrupts,
                rssi(board.detectors.get(Receiver.A)), rssi(board.detectors.get(Receiver.B)),
                board.detectorConversions, board.receiverAudio(), board.beeper.sequence,
                board.receiveTuning, board.frequency(Receiver.A), board.frequency(Receiver.B),
                board.receiveTunes[Receiver.A.ordinal()], board.receiveTunes[Receiver.B.ordinal()], board.receiveAudioGate(),
                sourceHz(board, Receiver.A), sourceHz(board, Receiver.B),
                rssi(board.receivedSignal(Receiver.A)), rssi(board.receivedSignal(Receiver.B)),
                pllStatus(board.receivePll) + consoleStatus(board) + tpu4Status(board) + eepromStatus(board)
                    + toneCadenceStatus(board)
                    + decTraceStatus(board)
                    + board.display.windowStatus()
                    + (board.touchLatency == null ? "" : board.touchLatency.status())
                    + (board.main.bus.mainTpu3 == null ? "" : board.main.bus.mainTpu3.status(board.main.steps))
                    + (board.satelliteReplay == null ? "" : board.satelliteReplay.status(board)));
            Path temporary = directory.resolve("state.tmp");
            Files.writeString(temporary, state);
            Files.move(temporary, directory.resolve("state.json"), StandardCopyOption.ATOMIC_MOVE,
                StandardCopyOption.REPLACE_EXISTING);
        }

        private String tpu4Status(Board board) {
            var bus = board.main.bus;
            if (bus.mainTpu4 == null) return "";
            return String.format(",\"tpu4_count\":%d,\"tpu4_total\":%d,\"tpu4_running\":%b",
                bus.mainTpu4.count(board.main.steps), bus.mainTpu4.total(board.main.steps), bus.mainTpu4.running);
        }

        private final boolean reportDecTrace = "1".equals(System.getenv("FT3DR_SIM_DEC_TRACE"));

        private String decTraceStatus(Board board) {
            if (!reportDecTrace || !paused || board.receiveTonePins == null) return "";
            var bus = board.main.bus;
            long[] counters = new long[8];
            for (int index = 0; index < counters.length; index++) {
                counters[index] = bus.readWord(0xFEE300 + 4L * index, 4) & 0xFFFFFFFFL;
            }
            byte[] ring = new byte[2048];
            for (int index = 0; index < ring.length; index++) ring[index] = (byte) bus.raw(0xFEE320 + index);
            return ",\"dec_trace\":" + Arrays.toString(counters)
                + ",\"dec_ring\":\"" + java.util.HexFormat.of().formatHex(ring) + "\"";
        }

        private final boolean reportToneCadence = "1".equals(System.getenv("FT3DR_SIM_TONE_CADENCE"));

        private String toneCadenceStatus(Board board) {
            if (!reportToneCadence || board.receiveTonePins == null) return "";
            // The opt-in clean-room bench exports a fixed MAIN RAM record.
            long[] counters = new long[8];
            for (int index = 0; index < counters.length; index++) {
                counters[index] = board.main.bus.readWord(0xFEE040 + 4L * index, 4) & 0xFFFFFFFFL;
            }
            return ",\"tone_cadence\":" + Arrays.toString(counters);
        }

        private String eepromStatus(Board board) {
            if (board.eeprom.evidence == null) return "";
            return String.format(",\"eeprom_reads\":%d,\"eeprom_writes\":%d",
                board.eeprom.reads, board.eeprom.writes);
        }

        private String consoleStatus(Board board) {
            if (!board.console) return "";
            return String.format(",\"pll_lock_mask\":%d,\"pll_lock_reads\":%d,\"touch_taps\":%d,"
                + "\"pll_pin_lock_reads\":%d,\"pll_invalid_pin_reads\":%d,\"pll_pin_sample\":%d,"
                + "\"console_audio_eligibility\":%d,\"audio_a_closed\":%d,\"audio_b_closed\":%d,"
                + "\"foundry_scan_requests\":%d,\"console_snapshot\":%s",
                board.lockMask(), board.lockReads, board.deliveredTaps, board.pinLockReads, board.invalidPinLockReads, board.lastPinLockSample,
                board.usesAudioEligibility ? board.audioEligibility : -1, board.audioAClosed, board.audioBClosed,
                board.foundryScan == null ? 0 : board.foundryScan.requests,
                Arrays.toString(board.consolePackets.acknowledged))
                + String.format(",\"native_view\":%s,\"native_acks\":%d,\"native_dropped_acks\":%d,\"native_identical_retries\":%d,"
                    + "\"native_wire_bytes\":%d,\"native_compact_faults\":%d,\"native_frame_marker\":%d",
                    Arrays.toString(board.consolePackets.nativeView), board.consolePackets.nativeAcks,
                    board.consolePackets.nativeDroppedAcks, board.consolePackets.nativeIdenticalRetries,
                    board.consolePackets.nativeWireBytes, board.consolePackets.compactFaults,
                    board.consolePackets.nativeFrameMarker)
                + board.consolePackets.wireStatus()
                + (board.decDrops == null ? "" : ",\"dec_drop_events\":" + Arrays.deepToString(board.decDrops.toArray()))
                + (board.decActivityDrops == null ? "" : ",\"dec_activity_events\":"
                    + Arrays.deepToString(board.decActivityDrops.toArray()))
                + (board.audioRouteEvents == null ? "" : ",\"audio_route_events\":"
                    + Arrays.deepToString(board.audioRouteEvents.toArray()))
                + (board.subPcmTrace == null ? "" : board.subPcmTrace.status())
                + (board.consolePackets.wireEvidence == null ? "" : ",\"last_touch_delivery_step\":" + board.lastTouchDeliveryStep)
                + (board.main.bus.huntDiagnostics == null ? "" : board.main.bus.huntDiagnostics.state());
        }

        private String pllStatus(Ak1574Bus pll) {
            if (pll == null) return "";
            return String.format(",\"pll_a_lo\":%d,\"pll_b_lo\":%d,"
                + "\"pll_a_frames\":%d,\"pll_b_frames\":%d,\"pll_a_commits\":%d,\"pll_b_commits\":%d,"
                + "\"pll_errors\":%d,\"pll_mailbox_writes\":%d", pll.chips[0].activeLo, pll.chips[1].activeLo,
                pll.chips[0].frames, pll.chips[1].frames, pll.chips[0].commits, pll.chips[1].commits,
                pll.malformed, pll.mailboxWrites);
        }

        private int sourceHz(Board board, Receiver receiver) {
            DetectorInput input = board.detectors.get(receiver);
            return input == null ? -1 : input.frequencyHz();
        }

        private int rssi(DetectorInput input) {
            return input == null ? -1 : input.rssi();
        }

        @Override
        public void close() throws IOException {
            input.close();
        }
    }

    private List<KeyEvent> readEvents(String[] args) throws IOException {
        List<KeyEvent> events = new ArrayList<>();
        if (args.length >= 5 && !args[4].isBlank()) {
            for (String line : Files.readAllLines(Path.of(args[4]))) {
                if (line.isBlank() || line.startsWith("#")) continue;
                String[] fields = line.trim().split("\\s+");
                if (fields.length != 3 || (!fields[2].equals("down") && !fields[2].equals("up"))) {
                    throw new IllegalArgumentException("Expected: instruction-count KEY down|up");
                }
                events.add(new KeyEvent(Long.parseLong(fields[0]), Key.valueOf(fields[1]), fields[2].equals("down")));
            }
        }
        events.sort(Comparator.comparingLong(KeyEvent::step));
        return events;
    }

    private static int supplyProfile(String profile) {
        return switch (profile) {
            case "battery" -> 0x6c00; // Nominal 7.4 V pack, left-aligned AN0 sample.
            case "battery-low" -> 0x5800;
            case "battery-unavailable" -> -1;
            case "", "external" -> 0xbb00;
            default -> throw new IllegalArgumentException(
                "FT3DR_SUPPLY must be battery, battery-low, battery-unavailable or external");
        };
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        Path mainPath = Path.of(args[0]);
        Path subPath = Path.of(args[1]);
        long limit = Long.parseLong(args[2]);
        boolean continuous = args.length >= 6 && !args[5].isEmpty();
        if (continuous) limit = Long.MAX_VALUE;
        Path trace = Path.of(args[3]);
        List<KeyEvent> events = readEvents(args);
        int supplySample = supplyProfile(args.length >= 9 ? args[8] : "");
        Board board = new Board(supplySample);
        Path eepromPath = args.length >= 7 && !args[6].isEmpty() ? Path.of(args[6]) : null;
        if (eepromPath != null) board.eeprom.load(eepromPath);
        boolean bluetoothScan = args.length >= 8 && args[7].equals("scan");
        boolean bluetoothProbe = bluetoothScan || args.length >= 8 && args[7].equals("1");
        boolean probeStarted = false;
        boolean scanStarted = false;
        byte[] subFirmware = Files.readAllBytes(subPath);
        if (bluetoothProbe) {
            String digest = java.util.HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(subFirmware));
            if (!digest.equals("b93570b3c2f69ccb51c113c893b4bc4c414cf78ceddde478748404e0768c6230")) {
                throw new IllegalArgumentException("The Bluetooth driver probe requires stock SUB v1.02");
            }
        }
        Cpu main = board.main = new Cpu(board, Chip.MAIN, Files.readAllBytes(mainPath));
        if (board.console && "1".equals(System.getenv("FT3DR_SIM_XOMBE_BOOT_PROBE"))) {
            board.xombeBootProbe = new XombeBootProbe(main.sha256);
        }
        if (board.console && "1".equals(System.getenv("FT3DR_SIM_SUB_PCM_TRACE"))) {
            board.subPcmTrace = new SubPcmTrace(main.sha256);
        }
        if (main.bus.mainTpu4 != null) {
            String clock = System.getenv("FT3DR_SIM_MAIN_SCKCR");
            if (clock != null && !clock.isBlank()) {
                int value = Integer.decode(clock);
                if (value < 0 || value > 0xffff) throw new IllegalArgumentException("Invalid MAIN clock selector");
                main.bus.writeWord(MainTpu4.CLOCK, 2, value);
            }
            if ("1".equals(System.getenv("FT3DR_SIM_TPU4_SEED_CONTROLS"))) {
                main.bus.writeWord(MainTpu4.MODULE_STOP, 2, 0x0401);
                main.bus.raw(MainTpu4.START, 0x04);
                main.bus.raw(MainTpu4.SYNC, 0x12);
            }
        }
        Cpu sub = board.sub = new Cpu(board, Chip.SUB, subFirmware);
        long slices = 0;
        int event = 0;
        long nextReport = 1000000;
        long nextEepromSave = System.nanoTime() + 5000000000L;
        try (LiveSession live = continuous ? new LiveSession(Path.of(args[5])) : null) {
            while (slices < limit && main.fault == null && sub.fault == null) {
                monitor.checkCancelled();
                if (live != null) {
                    if (live.pauseAtMainStep >= 0 && main.steps >= live.pauseAtMainStep) {
                        live.pauseAtMainStep = -1;
                        live.paused = true;
                        live.nextPoll = 0;
                    }
                    long now = System.nanoTime();
                    if (now >= live.nextInputPoll) {
                        live.poll(board);
                        live.nextInputPoll = now + 4_000_000L;
                        if (live.quit) break;
                    }
                    if (now >= live.nextPoll || board.display.writes - live.lastFrameWrites >= Tft.WIDTH * Tft.HEIGHT) {
                        live.publish(board, slices);
                        live.nextPoll = System.nanoTime() + 20_000_000L;
                    }
                }
                if (live != null && live.paused) {
                    Thread.sleep(25);
                    continue;
                }
                while (event < events.size() && events.get(event).step <= slices) {
                    KeyEvent input = events.get(event++);
                    board.key(input.key, input.down);
                }
                if (board.simulatedPtt != null) board.simulatedPtt.service(main.steps);
                long next = Math.min(slices + 2048, limit);
                if (event < events.size()) next = Math.min(next, events.get(event).step);
                if (live != null && live.pauseAtMainStep >= 0) {
                    next = Math.min(next, slices + live.pauseAtMainStep - main.steps);
                }
                long quantum = next - slices;
                slices = next;
                main.run(main.steps + quantum);
                if (board.eeprom.traceDecQueue) board.eeprom.sampleDecQueue(main.bus);
                sub.run(sub.steps + quantum);
                if (board.touchLatency != null) board.touchLatency.observe(board);
                if (live != null && live.accessorySampleSequence != null) live.captureAccessoryAway(board);
                if (bluetoothProbe && !probeStarted && sub.bus.raw(0x122ad) == 1
                        && sub.bus.raw(0x87211) != 0 && sub.steps >= 16000000L) {
                    // Driver diagnostic after the reset path. Use the stock option menu's completion callback.
                    sub.callRxDriver(0xfff3969bL, 0xfff391e2L);
                    probeStarted = true;
                }
                if (probeStarted && board.bluetooth.greeted) {
                    if (!bluetoothScan || !board.bluetooth.scanAcknowledgement.isEmpty()) break;
                    if (!scanStarted && sub.bus.raw(0x122ad) == 2) {
                        // The stock settings screen supplies this result table and callback to the scan driver.
                        sub.reg("R2", 0xfff38af0L);
                        sub.callRxDriver(0xfff3976aL, 0x10469);
                        scanStarted = true;
                    }
                }
                if (live != null && eepromPath != null && System.nanoTime() >= nextEepromSave) {
                    board.eeprom.save(eepromPath);
                    nextEepromSave = System.nanoTime() + 5000000000L;
                }
                if (slices >= nextReport) {
                    printf("Board cycle %d MAIN=%08x SUB=%08x IRQ=%d link=%d/%d TFT=%d EEPROM=%d/%d ER1=%08x ER6=%08x LCD state=%d%n",
                        slices, main.pc(), sub.pc(), board.powerInterrupts, board.mainTx, board.subTx,
                        board.display.writes, board.eeprom.reads, board.eeprom.writes, main.reg("er1"),
                        main.reg("er6"), board.sub.bus.raw(0x8c4c));
                    nextReport += 1000000;
                }
            }
            if (live != null) live.publish(board, slices);
        } finally {
            if (eepromPath != null) board.eeprom.save(eepromPath);
        }
        StringBuilder out = new StringBuilder();
        printf("RX graphics accelerated copy=%d fill=%d pixels%n", sub.copiedPixels, sub.filledPixels);
        printf("Scalar p-code instructions MAIN=%d SUB=%d%n", main.scalarSteps, sub.scalarSteps);
        if (!continuous && board.beeper.events > 0) {
            board.beeper.publish(trace.toAbsolutePath().getParent(), true);
            printf("MAIN TMO3 audio segments=%d%n", board.beeper.events);
        }
        board.summarize(out);
        board.display.summarize(out, trace.resolveSibling("lcd.png"));
        out.append('\n');
        main.summary(out);
        out.append('\n');
        sub.summary(out);
        Files.writeString(trace, out.toString());
        if (board.xombeBootProbe != null) board.xombeBootProbe.save(trace);
        if (board.subPcmTrace != null) board.subPcmTrace.save(trace);
    }
}
