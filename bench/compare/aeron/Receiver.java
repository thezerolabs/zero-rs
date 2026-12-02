package compare.aeron;

import compare.common.Args;
import compare.common.Decide;
import io.aeron.Aeron;
import io.aeron.ExclusivePublication;
import io.aeron.FragmentAssembler;
import io.aeron.Publication;
import io.aeron.Subscription;
import io.aeron.logbuffer.FragmentHandler;
import java.nio.ByteOrder;
import org.agrona.concurrent.UnsafeBuffer;

/**
 * The receiving end of the Aeron runs at `none`: a process of its own, on the same media driver
 * as the writer. It takes each message from the writer's stream, runs the decide step on it, and
 * answers with the message's number, 8 bytes, on the reply stream: one answer for each message.
 * It runs until it is stopped.
 *
 * <pre>
 * Receiver --aeron DIR --channel CHANNEL --reply CHANNEL
 * </pre>
 */
public final class Receiver {
    private Receiver() {}

    public static void main(String[] argv) throws Exception {
        Args args = new Args(argv, new String[0], "aeron", "channel", "reply");
        String dir = args.need("aeron");
        String channel = args.need("channel");
        String reply = args.need("reply");
        long deadline = Setup.deadline();
        try (Aeron aeron = Setup.connect(dir, deadline);
                Subscription in = aeron.addSubscription(channel, Setup.STREAM);
                ExclusivePublication out = aeron.addExclusivePublication(reply, Setup.REPLY_STREAM)) {
            System.out.println("receiver: on " + channel + " stream " + Setup.STREAM + ", answering on " + reply
                    + " stream " + Setup.REPLY_STREAM);
            Decide decide = new Decide();
            UnsafeBuffer answer = new UnsafeBuffer(new byte[8]);
            // A message longer than one frame comes in fragments: the assembler gives it whole.
            FragmentHandler handler = new FragmentAssembler((buffer, offset, length, header) -> {
                int at = decide.decide(length);
                buffer.getBytes(offset, decide.kept(), at, length);
                answer.putLong(0, buffer.getLong(offset, ByteOrder.LITTLE_ENDIAN), ByteOrder.LITTLE_ENDIAN);
                // Every answer is sent: while the stream back is full, the receiver waits for it.
                // Only when the writer has gone (not connected, closed) is an answer left unsent.
                while (true) {
                    long result = out.offer(answer, 0, 8);
                    if (result > 0 || (result != Publication.BACK_PRESSURED && result != Publication.ADMIN_ACTION)) {
                        break;
                    }
                    Thread.onSpinWait();
                }
            });
            while (true) {
                if (in.poll(handler, Setup.FRAGMENTS) == 0) {
                    Thread.onSpinWait();
                }
            }
        }
    }
}
