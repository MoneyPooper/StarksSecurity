package com.starkssecurity;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * Test class for DetectionResult covering standardized detection result model.
 */
class DetectionResultTest {

    private DetectionResult violationResult;
    private DetectionResult nonViolationResult;

    @BeforeEach
    void setUp() {
        violationResult = new DetectionResult(true, 0.9, 0.8, "movement", "movement",
                "High confidence violation", null, null);
        nonViolationResult = new DetectionResult(false, 0.2, 0.1, "chat", "chat",
                "Low confidence non-violation", null, null);
    }

    @Test
    void testIsViolation() {
        assertTrue(violationResult.isViolation());
        assertFalse(nonViolationResult.isViolation());
    }

    @Test
    void testConfidence() {
        assertEquals(0.9, violationResult.getConfidence());
        assertEquals(0.2, nonViolationResult.getConfidence());
    }

    @Test
    void testSeverity() {
        assertEquals(0.8, violationResult.getSeverity());
        assertEquals(0.1, nonViolationResult.getSeverity());
    }

    @Test
    void testCheckId() {
        assertEquals("movement", violationResult.getCheckId());
        assertEquals("chat", nonViolationResult.getCheckId());
    }

    @Test
    void testCategory() {
        assertEquals("movement", violationResult.getCategory());
        assertEquals("chat", nonViolationResult.getCategory());
    }

    @Test
    void testDescription() {
        assertEquals("High confidence violation", violationResult.getDescription());
        assertEquals("Low confidence non-violation", nonViolationResult.getDescription());
    }

    @Test
    void testEvidence() {
        // Evidence map test
        var metadata = violationResult.getMetadata();
        assertNotNull(metadata);
    }

    @Test
    void testMetadata() {
        // Metadata map test
        var metadata = nonViolationResult.getMetadata();
        assertNotNull(metadata);
    }

    @Test
    void testEquals() {
        DetectionResult same = new DetectionResult(true, 0.9, 0.8, "movement", "movement",
                "High confidence violation", null, null);
        assertEquals(violationResult, same);
    }

    @Test
    void testHashCode() {
        DetectionResult same = new DetectionResult(true, 0.9, 0.8, "movement", "movement",
                "High confidence violation", null, null);
        assertEquals(violationResult.hashCode(), same.hashCode());
    }

    @Test
    void testToString() {
        String str = violationResult.toString();
        assertNotNull(str);
        assertTrue(str.length() > 0);
    }

    @Test
    void testCreateWithLowConfidence() {
        DetectionResult low = DetectionResult.createWithLowConfidence("chat", "mild activity");
        assertFalse(low.isViolation());
        assertTrue(low.getConfidence() < 0.5);
    }

    @Test
    void testCreateWithHighSeverity() {
        DetectionResult high = DetectionResult.createWithHighSeverity("movement", "major violation");
        assertTrue(high.isViolation());
        assertTrue(high.getSeverity() > 0.5);
    }

    @Test
    void testWithEvidenceMap() {
        DetectionResult withEvidence = DetectionResult.withEvidenceMap(
                true, 0.95, 0.9, "packet", "packet",
                "Evidence-based violation", null, null,
                java.util.Map.of("source", "logs", "type", "packet-sniff"));
        assertTrue(withEvidence.isViolation());
        assertEquals("logs", withEvidence.getMetadata().get("source"));
    }

    @Test
    void testWithMetadataMap() {
        DetectionResult withMeta = DetectionResult.withMetadataMap(
                false, 0.3, 0.2, "chat", "chat",
                "Non-violation with metadata", null, null,
                java.util.Map.of("player", "testplayer", "action", "warn"));
        assertFalse(withMeta.isViolation());
        assertEquals("testplayer", withMeta.getMetadata().get("player"));
    }
}