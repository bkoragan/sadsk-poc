package sadsk.wire;

/** Raised when a wire artifact is outside the adapter's declared grammar (decision INDETERMINATE). */
public class UnsupportedWireFormatException extends Exception {
    public UnsupportedWireFormatException(String message) {
        super(message);
    }
}

