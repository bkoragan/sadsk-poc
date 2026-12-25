package sadsk.wire;

import sadsk.canonical.Authority;
import sadsk.model.ConstraintEnvelope;

/**
 * Adapter contract (draft section 4.2). An adapter is sound for its grammar when every accepted
 * input's effective authority, as enforced under the envelope, is contained in the returned
 * canonical authority. An adapter never sees the parent: a dimension that neither the artifact nor
 * the envelope bounds MUST be returned as unbounded. Inputs outside
 * the declared grammar MUST raise UnsupportedWireFormatException (decision INDETERMINATE).
 */
public interface AuthorityAdapter {
    String name();

    /** Version of the accepted grammar; recorded in every evidence record. */
    String grammarVersion();

    /** True when the artifact delegates authority to another holder (depth must strictly decrease). */
    default boolean delegationHop() { return false; }

    Authority normalize(String wire, ConstraintEnvelope envelope) throws UnsupportedWireFormatException;
}

