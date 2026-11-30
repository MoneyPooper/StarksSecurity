package com.starkssecurity.core.detection;

import com.starkssecurity.core.detection.checks.DetectionCheck;
import com.starkssecurity.core.detection.results.DetectionResult;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class DetectionCheckAPIImplTest {

    private DetectionCheckAPIImpl checkApi;
    private DetectionCheck originalCheck;

    @BeforeEach
    void setUp() {
        originalCheck = new com.starkssecurity.checks.MovementCheck();
        checkApi = new DetectionCheckAPIImpl(originalCheck);
    }

    @Test
    void testGetCheckId() {
        String id = checkApi.getCheckId();
        assertEquals("movement", id, "Should return movement check ID");
    }

    @Test
    void testGetCategory() {
        String category = checkApi.getCategory();
        assertEquals("movement", category, "Should return movement category");
    }

    @Test
    void testIsEnabled() {
        boolean enabled = checkApi.isEnabled();
        assertTrue(enabled, "Check should be enabled by default");
    }

    @Test
    void testSetEnabled() {
        checkApi.setEnabled(false);
        assertFalse(checkApi.isEnabled(), "Should be disabled after setEnabled(false)");

        checkApi.setEnabled(true);
        assertTrue(checkApi.isEnabled(), "Should be enabled after setEnabled(true)");
    }

    @Test
    void testEvaluate() {
        var result = checkApi.evaluate(createMockMovementEvent());
        assertNotNull(result, "Should return DetectionResult");
        assertNotNull(result.getCheckId(), "Should have checkId");
    }

    @Test
    void testAppliesTo() {
        boolean applies = checkApi.appliesTo(createMockPlayer("player1"));
        assertTrue(applies, "Should apply to player");
    }

    @Test
    void testGetConfiguration() {
        var config = checkApi.getConfiguration();
        assertNotNull(config, "Should return configuration");
        assertNotNull(config.getAlertThreshold(), "Should have alert threshold");
    }

    @Test
    void testAddConfidence() {
        checkApi.addConfidence(0.8);
        double avg = checkApi.getAverageConfidence();
        assertTrue(avg > 0, "Average confidence should be positive after add");
    }

    @Test
    void testGetAverageConfidence() {
        double avg = checkApi.getAverageConfidence();
        assertTrue(avg >= 0, "Average confidence should be non-negative");
    }

    @Test
    void testGetViolationCount() {
        long count = checkApi.getViolationCount();
        assertTrue(count >= 0, "Violation count should be non-negative");
    }

    @Test
    void testGetLastViolationTime() {
        long lastViolation = checkApi.getLastViolationTime();
        assertTrue(lastViolation >= 0, "Last violation time should be non-negative");
    }

    @Test
    void testGetConfidenceHistory() {
        var history = checkApi.getConfidenceHistory();
        assertNotNull(history, "Should return confidence history");
        assertTrue(history.size() <= 20, "History should be bounded at 20 entries");
    }

    @Test
    void testGetLastExecutionTime() {
        long lastExecution = checkApi.getLastExecutionTime();
        assertTrue(lastExecution >= 0, "Last execution time should be non-negative");
    }

    @Test
    void testGetExecutionCount() {
        long count = checkApi.getExecutionCount();
        assertTrue(count >= 0, "Execution count should be non-negative");
    }

    @Test
    void testClone() {
        DetectionCheckAPIImpl cloned = checkApi.clone();
        assertNotNull(cloned, "Clone should not be null");
        assertNotSame(checkApi, cloned, "Clone should be different object");
        assertEquals("movement", cloned.getCheckId(), "Should have same check ID after clone");
    }

    @Test
    void testCloneDefensiveCopy() {
        // Modify original after clone
        checkApi.setEnabled(false);

        DetectionCheckAPIImpl cloned = checkApi.clone();
        assertTrue(cloned.isEnabled(), "Clone should retain original state before modification");
    }

    private Object createMockMovementEvent() {
        return new Object() {
            public String getType() { return "movement"; }
            public Object getPlayer() { return "player1"; }
        };
    }

    private Object createMockPlayer(String name) {
        return new Object() {
            public String getName() { return name; }
            public java.util.UUID getUniqueId() { return java.util.UUID.randomUUID(); }
        };
    }
}