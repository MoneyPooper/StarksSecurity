package com.starkssecurity.core.detection.results;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class DetectionResultTest {

    private com.starkssecurity.core.detection.results.DetectionResult result;

    @BeforeEach
    void setUp() {
        result = new com.starkssecurity.core.detection.results.DetectionResult();
    }

    @Test
    void testIsViolation() {
        result.setViolation(true);
        assertTrue(result.isViolation(), "Should be violation after setViolation(true)");

        result.setViolation(false);
        assertFalse(result.isViolation(), "Should not be violation after setViolation(false)");
    }

    @Test
    void testConfidence() {
        result.setConfidence(0.75);
        assertEquals(0.75, result.getConfidence(), 0.001, "Should have confidence 0.75");

        result.setConfidence(0.0);
        assertEquals(0.0, result.getConfidence(), 0.001, "Should have confidence 0.0");

        result.setConfidence(1.0);
        assertEquals(1.0, result.getConfidence(), 0.001, "Should have confidence 1.0");
    }

    @Test
    void testSeverity() {
        result.setSeverity(0.5);
        assertEquals(0.5, result.getSeverity(), 0.001, "Should have severity 0.5");
    }

    @Test
    void testCheckId() {
        result.setCheckId("movement");
        assertEquals("movement", result.getCheckId(), "Should have checkId");

        result.setCheckId("chat");
        assertEquals("chat", result.getCheckId(), "Should update checkId");
    }

    @Test
    void testCategory() {
        result.setCategory("movement");
        assertEquals("movement", result.getCategory(), "Should have category");
    }

    @Test
    void testDescription() {
        result.setDescription("Test violation description");
        assertEquals("Test violation description", result.getDescription(), "Should have description");
    }

    @Test
    void testEvidence() {
        java.util.Map<String, Object> evidence = new java.util.HashMap<>();
        evidence.put("key", "value");
        result.setEvidence(evidence);
        assertEquals(evidence, result.getEvidence(), "Should have evidence map");
    }

    @Test
    void testMetadata() {
        java.util.Map<String, Object> metadata = new java.util.HashMap<>();
        metadata.put("player", "test");
        result.setMetadata(metadata);
        assertEquals(metadata, result.getMetadata(), "Should have metadata map");
    }

    @Test
    void testEqualsSameValues() {
        com.starkssecurity.core.detection.results.DetectionResult r1 = new com.starkssecurity.core.detection.results.DetectionResult();
        r1.setViolation(true);
        r1.setConfidence(0.75);
        r1.setSeverity(0.5);
        r1.setCheckId("movement");
        r1.setCategory("movement");
        r1.setDescription("Test");
        r1.setEvidence(new java.util.HashMap<>());
        r1.setMetadata(new java.util.HashMap<>());

        com.starkssecurity.core.detection.results.DetectionResult r2 = new com.starkssecurity.core.detection.results.DetectionResult();
        r2.setViolation(true);
        r2.setConfidence(0.75);
        r2.setSeverity(0.5);
        r2.setCheckId("movement");
        r2.setCategory("movement");
        r2.setDescription("Test");
        r2.setEvidence(new java.util.HashMap<>());
        r2.setMetadata(new java.util.HashMap<>());

        assertEquals(r1, r2, "DetectionResults with same values should be equal");
    }

    @Test
    void testEqualsDifferentValues() {
        com.starkssecurity.core.detection.results.DetectionResult r1 = new com.starkssecurity.core.detection.results.DetectionResult();
        r1.setViolation(true);
        r1.setCheckId("movement");

        com.starkssecurity.core.detection.results.DetectionResult r2 = new com.starkssecurity.core.detection.results.DetectionResult();
        r2.setViolation(false);
        r2.setCheckId("chat");

        assertNotEquals(r1, r2, "DetectionResults with different values should not be equal");
    }

    @Test
    void testHashCodeConsistency() {
        com.starkssecurity.core.detection.results.DetectionResult r1 = new com.starkssecurity.core.detection.results.DetectionResult();
        r1.setViolation(true);
        r1.setConfidence(0.75);

        com.starkssecurity.core.detection.results.DetectionResult r2 = new com.starkssecurity.core.detection.results.DetectionResult();
        r2.setViolation(true);
        r2.setConfidence(0.75);

        assertEquals(r1.hashCode(), r2.hashCode(), "Equal objects should have same hashCode");
    }

    @Test
    void testToString() {
        result.setViolation(true);
        result.setCheckId("movement");
        result.setDescription("Test violation");

        String str = result.toString();
        assertNotNull(str, "toString should not return null");
        assertTrue(str.length() > 0, "toString should return non-empty string");
    }
}