package sadsk.core;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.Test;

import sadsk.canonical.Violation;
import sadsk.experiment.WorkedExample;
import sadsk.experiment.WorkedExample.Step;
import sadsk.model.Decision;

/** The decisions printed in Section 1.2 and Fig. 1 of the paper. */
class WorkedExampleTest {
    @Test
    void decisionsAreThoseOfThePaper() {
        List<Step> s = WorkedExample.run();
        for (int i = 0; i < 3; i++) assertEquals(Decision.PERMIT, s.get(i).result().decision(), s.get(i).name());
        for (int i = 3; i < s.size(); i++) assertEquals(Decision.DENY, s.get(i).result().decision(), s.get(i).name());
        assertEquals(Set.of(Violation.MAX_ROWS, Violation.PAYMENT_AMOUNT, Violation.PAYMENT_RECIPIENTS, Violation.OBJECTS, Violation.AGENTS,
                Violation.DEPTH, Violation.VALIDITY, Violation.PURPOSE), violations(s, 3));
        assertEquals(Set.of(Violation.MAX_ROWS, Violation.PAYMENT_AMOUNT, Violation.PAYMENT_RECIPIENTS, Violation.OBJECTS, Violation.AUDIENCE,
                Violation.DEPTH, Violation.VALIDITY, Violation.PURPOSE), violations(s, 4));
        assertEquals(Set.of(Violation.AUDIENCE), violations(s, 5));
        assertEquals(Set.of(Violation.AGENTS, Violation.AUDIENCE, Violation.VALIDITY, Violation.PURPOSE), violations(s, 6));
    }

    private static Set<Violation> violations(List<Step> s, int i) { return Set.copyOf(s.get(i).result().evidence().violations()); }
}
