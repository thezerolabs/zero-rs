package compare.common;

import java.util.Arrays;

/**
 * Message `n` of a run: its payload is `size` bytes, of which the first eight are `n`, least
 * significant byte first, and every other byte is 0xAB.
 */
public final class Message {
    /** Every byte after the number. */
    public static final byte FILL = (byte) 0xAB;

    private Message() {}

    /** A new message `n` of `size` bytes. */
    public static byte[] make(long n, int size) {
        byte[] bytes = blank(size);
        number(bytes, 0, n);
        return bytes;
    }

    /** `size` bytes of filling, for a driver that writes each message's number into one buffer. */
    public static byte[] blank(int size) {
        byte[] bytes = new byte[size];
        Arrays.fill(bytes, FILL);
        return bytes;
    }

    /** Writes `n` into the eight bytes at `at`, least significant first. */
    public static void number(byte[] into, int at, long n) {
        for (int i = 0; i < 8; i++) {
            into[at + i] = (byte) (n >>> (8 * i));
        }
    }

    /** The number in the eight bytes at `at`. */
    public static long numberOf(byte[] from, int at) {
        long n = 0;
        for (int i = 7; i >= 0; i--) {
            n = (n << 8) | (from[at + i] & 0xFF);
        }
        return n;
    }
}
