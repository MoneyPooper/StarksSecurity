package com.starkssecurity.checks;

import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;
import com.starkssecurity.checks.WarningCheck;

/**
 * Test suite for WarningCheck.
 * Contains comprehensive tests for check initialization, configuration,
 * evaluation, and standard API methods.
 */
public class WarningCheckTest {

    @Test
    public void testInitialization() {
        WarningCheck check = new WarningCheck();
        assertNotNull(check, "Check should be instantiable");
        assertNotNull(check.getCheckId(), "Check should have a checkId");
        assertFalse(check.getCheckId().isEmpty(), "Check ID should not be empty");
    }

    @Test
    public void testCheckId() {
        WarningCheck check = new WarningCheck();
        assertEquals("warning", check.getCheckId(), "Check ID should be 'warning'");
    }

    @Test
    public void testCategory() {
        WarningCheck check = new WarningCheck();
        assertEquals("warning", check.getCategory(), "Check category should be 'warning'");
    }

    @Test
    public void testIsEnabledByDefault() {
        WarningCheck check = new WarningCheck();
        assertTrue(check.isEnabled(), "Check should be enabled by default");
    }

    @Test
    public void testSetEnabled() {
        WarningCheck check = new WarningCheck();
        check.setEnabled(false);
        assertFalse(check.isEnabled(), "Check should be disableable");
        check.setEnabled(true);
        assertTrue(check.isEnabled(), "Check should be re-enableable");
    }

    @Test
    public void testEvaluateWithNullEvent() {
        WarningCheck check = new WarningCheck();
        assertNull(check.evaluateEvent(null), "Should return null for null event");
    }

    @Test
    public void testEvaluateWithInvalidEventType() {
        WarningCheck check = new WarningCheck();
        // Create a null-like event that's not the right type
        Object invalidEvent = new Object();
        assertNull(check.evaluateEvent(invalidEvent), "Should handle invalid event types");
    }

    @Test
    public void testAddConfidence() {
        WarningCheck check = new WarningCheck();
        check.addConfidence(0.5f);
        float avg = check.getAverageConfidence();
        assertTrue(avg > 0, "Average confidence should be positive after adding");
    }

    @Test
    public void testGetAverageConfidence() {
        WarningCheck check = new WarningCheck();
        check.addConfidence(0.3f);
        check.addConfidence(0.7f);
        check.addConfidence(0.5f);
        float avg = check.getAverageConfidence();
        assertEquals(0.5f, avg, "Average confidence should be 0.5f");
    }

    @Test
    public void testGetViolationCount() {
        WarningCheck check = new WarningCheck();
        assertEquals(0, check.getViolationCount(), "Initial violation count should be 0");
        check.incrementViolationCount();
        assertEquals(1, check.getViolationCount(), "Violation count should be 1 after one increment");
    }

    @Test
    public void testGetLastViolationTime() {
        WarningCheck check = new WarningCheck();
        long initialTime = check.getLastViolationTime();
        assertTrue(initialTime > 0, "Last violation time should be positive");
    }

    @Test
    public void testGetLastExecutionTime() {
        WarningCheck check = new WarningCheck();
        long initialTime = check.getLastExecutionTime();
        assertTrue(initialTime > 0, "Last execution time should be positive");
    }

    @Test
    public void testGetExecutionCount() {
        WarningCheck check = new WarningCheck();
        assertEquals(0, check.getExecutionCount(), "Initial execution count should be 0");
        check.incrementExecutionCount();
        assertEquals(1, check.getExecutionCount(), "Execution count should be 1 after one increment");
    }

    @Test
    public void testClone() {
        WarningCheck original = new WarningCheck();
        WarningCheck clone = original.clone();
        assertNotNull(clone, "Cloned check should not be null");
        assertEquals(original.getCheckId(), clone.getCheckId(), "Clone should have same checkId");
        assertEquals(original.isEnabled(), clone.isEnabled(), "Clone should have same enabled state");
    }

    @Test
    public void testCloneDefensiveCopy() {
        WarningCheck original = new WarningCheck();
        original.addConfidence(0.8f);
        WarningCheck clone = original.cloneDefensiveCopy();
        assertNotNull(clone, "Defensive clone should not be null");
        // Modifying clone should not affect original
        clone.addConfidence(0.2f);
        float originalAvg = original.getAverageConfidence();
        float cloneAvg = clone.getAverageConfidence();
        assertTrue(cloneAvg > originalAvg, "Defensive copy should be independent");
    }

    @Test
    public void testAppliesTo() {
        WarningCheck check = new WarningCheck();
        // Test with valid player name
        assertTrue(check.appliesTo("Player1"), "Should apply to player");
        assertTrue(check.appliesTo(""), "Should apply to empty player (global check)");
    }

    @Test
    public void testToString() {
        WarningCheck check = new WarningCheck();
        String str = check.toString();
        assertNotNull(str, "toString should not return null");
        assertTrue(str.length() > 0, "toString should return non-empty string");
        assertTrue(str.contains("warning"), "toString should contain check ID");
    }

    @Test
    public void testSubCheckEvaluationBehavior() {
        WarningCheck check = new WarningCheck();
        // Test behavior sub-check
        assertNotNull(check.getSubChecks(), "Should have sub-checks");
        assertTrue(check.getSubChecks().size() > 0, "Should have at least one sub-check");

        Object behaviorEvent = check.createBehaviorEvent("suspicious_behavior");
        assertNotNull(behaviorEvent, "Should create behavior event");
        Object result = check.evaluateEvent(behaviorEvent);
        assertNotNull(result, "Should produce result for behavior pattern");
    }

    @Test
    public void testSubCheckEvaluationWarningFlags() {
        WarningCheck check = new WarningCheck();
        // Test warning flags sub-check
        Object warningEvent = check.createWarningFlagsEvent("suspicious_flags");
        assertNotNull(warningEvent, "Should create warning flags event");
        Object result = check.evaluateEvent(warningEvent);
        assertNotNull(result, "Should produce result for warning flags");
    }

    @Test
    public void testSubCheckEvaluationProgression() {
        WarningCheck check = new WarningCheck();
        // Test progression sub-check
        Object progressionEvent = check.createProgressionEvent("suspicious_progression");
        assertNotNull(progressionEvent, "Should create progression event");
        Object result = check.evaluateEvent(progressionEvent);
        assertNotNull(result, "Should produce result for progression");
    }

    @Test
    public void testSubCheckEvaluationPattern() {
        WarningCheck check = new WarningCheck();
        // Test pattern sub-check
        Object patternEvent = check.createPatternEvent("suspicious_pattern");
        assertNotNull(patternEvent, "Should create pattern event");
        Object result = check.evaluateEvent(patternEvent);
        assertNotNull(result, "Should produce result for pattern");
    }

    @Test
    public void testSubCheckEvaluationTiming() {
        WarningCheck check = new WarningCheck();
        // Test timing sub-check (30s decay interval)
        Object timingEvent = check.createTimingEvent("suspicious_warning_timing");
        assertNotNull(timingEvent, "Should create timing event");
        Object result = check.evaluateEvent(timingEvent);
        assertNotNull(result, "Should produce result for timing pattern");
    }
}