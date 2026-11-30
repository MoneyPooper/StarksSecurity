package com.starkssecurity.api;

import com.starkssecurity.models.DetectionResult;
import org.junit.jupiter.api.*;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

class DetectionResultTest {

    private DetectionResult result1;
    private DetectionResult result2;
    private DetectionResult result3;

    @BeforeEach
    void setUp() {
        result1 = new DetectionResult(true, 0.8, 0.6, "movement", "movement",
                "test violation 1", null, null);
        result2 = new DetectionResult(false, 0.3, 0.2, "combat", "combat",
                "no violation", null, null);
        result3 = new DetectionResult(true, 0.9, 0.7, "packet", "packet",
                "critical violation", null, null);
    }

    @Test
    void testIsViolation() {
        assertTrue(result1.isViolation(), "result1 should be a violation");
        assertFalse(result2.isViolation(), "result2 should not be a violation");
        assertTrue(result3.isViolation(), "result3 should be a violation");
    }

    @Test
    void testConfidence() {
        assertEquals(0.8, result1.getConfidence(), 0.001,
                "result1 confidence should be 0.8");
        assertEquals(0.3, result2.getConfidence(), 0.001,
                "result2 confidence should be 0.3");
        assertEquals(0.9, result3.getConfidence(), 0.001,
                "result3 confidence should be 0.9");
    }

    @Test
    void testSeverity() {
        assertEquals(0.6, result1.getSeverity(), 0.001,
                "result1 severity should be 0.6");
        assertEquals(0.2, result2.getSeverity(), 0.001,
                "result2 severity should be 0.2");
        assertEquals(0.7, result3.getSeverity(), 0.001,
                "result3 severity should be 0.7");
    }

    @Test
    void testCheckId() {
        assertEquals("movement", result1.getCheckId(),
                "result1 checkId should be movement");
        assertEquals("combat", result2.getCheckId(),
                "result2 checkId should be combat");
        assertEquals("packet", result3.getCheckId(),
                "result3 checkId should be packet");
    }

    @Test
    void testCategory() {
        assertEquals("movement", result1.getCategory(),
                "result1 category should be movement");
        assertEquals("combat", result2.getCategory(),
                "result2 category should be combat");
        assertEquals("packet", result3.getCategory(),
                "result3 category should be packet");
    }

    @Test
    void testDescription() {
        assertEquals("test violation 1", result1.getDescription(),
                "result1 description should be test violation 1");
        assertEquals("no violation", result2.getDescription(),
                "result2 description should be no violation");
        assertEquals("critical violation", result3.getDescription(),
                "result3 description should be critical violation");
    }

    @Test
    void testEvidence() {
        java.util.Map<String, Object> evidence = new java.util.HashMap<>();
        evidence.put("modifier", "is_flying");
        result1.setEvidence(evidence);
        assertEquals(evidence, result1.getEvidence(),
                "result1 evidence should be the modifier map");
    }

    @Test
    void testMetadata() {
        java.util.Map<String, Object> metadata = new java.util.HashMap<>();
        metadata.put("timestamp", System.currentTimeMillis());
        result1.setMetadata(metadata);
        assertEquals(metadata, result1.getMetadata(),
                "result1 metadata should be the timestamp map");
    }

    @Test
    void testEqualsSameValues() {
        DetectionResult copy = new DetectionResult(true, 0.8, 0.6, "movement", "movement",
                "test violation 1", null, null);
        assertEquals(result1, copy, "Results with same values should be equal");
    }

    @Test
    void testEqualsDifferentCheckId() {
        DetectionResult different = new DetectionResult(true, 0.8, 0.6, "combat", "combat",
                "different check", null, null);
        assertNotEquals(result1, different, "Results with different checkId should not be equal");
    }

    @Test
    void testEqualsDifferentSeverity() {
        DetectionResult different = new DetectionResult(true, 0.3, 0.2, "movement", "movement",
                "different severity", null, null);
        assertNotEquals(result1, different, "Results with different severity should not be equal");
    }

    @Test
    void testHashCode() {
        DetectionResult copy = new DetectionResult(true, 0.8, 0.6, "movement", "movement",
                "test violation 1", null, null);
        assertTrue(result1.hashCode() == copy.hashCode(),
                "Equal results should have same hashCode");
    }

    @Test
    void testToString() {
        String str = result1.toString();
        assertNotNull(str, "toString should not return null");
        assertTrue(str.length() > 0, "toString should return non-empty string");
        assertTrue(str.contains("movement"), "toString should contain checkId");
        assertTrue(str.contains("true"), "toString should contain isViolation flag");
    }

    @Test
    void testConstructorWithAllFields() {
        java.util.Map<String, Object> evidence = new java.util.HashMap<>();
        java.util.Map<String, Object> metadata = new java.util.HashMap<>();
        DetectionResult fullResult = new DetectionResult(true, 0.75, 0.55, "combat", "combat",
                "full test violation", evidence, metadata);
        assertTrue(fullResult.isViolation());
        assertEquals(0.75, fullResult.getConfidence(), 0.001);
        assertEquals(0.55, fullResult.getSeverity(), 0.001);
        assertEquals("combat", fullResult.getCheckId());
        assertEquals("combat", fullResult.getCategory());
        assertEquals("full test violation", fullResult.getDescription());
        assertEquals(evidence, fullResult.getEvidence());
        assertEquals(metadata, fullResult.getMetadata());
    }
}