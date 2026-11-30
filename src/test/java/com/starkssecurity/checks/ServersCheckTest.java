package com.starkssecurity.checks;

import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;
import com.starkssecurity.checks.ServersCheck;

/**
 * Test suite for ServersCheck.
 * Contains comprehensive tests for check initialization, configuration,
 * evaluation, and standard API methods.
 */
public class ServersCheckTest {

    @Test
    public void testInitialization() {
        ServersCheck check = new ServersCheck();
        assertNotNull(check, "Check should be instantiable");
        assertNotNull(check.getCheckId(), "Check should have a checkId");
        assertFalse(check.getCheckId().isEmpty(), "Check ID should not be empty");
    }

    @Test
    public void testCheckId() {
        ServersCheck check = new ServersCheck();
        assertEquals("servers", check.getCheckId(), "Check ID should be 'servers'");
    }

    @Test
    public void testCategory() {
        ServersCheck check = new ServersCheck();
        assertEquals("servers", check.getCategory(), "Check category should be 'servers'");
    }

    @Test
    public void testIsEnabledByDefault() {
        ServersCheck check = new ServersCheck();
        assertTrue(check.isEnabled(), "Check should be enabled by default");
    }

    @Test
    public void testSetEnabled() {
        ServersCheck check = new ServersCheck();
        check.setEnabled(false);
        assertFalse(check.isEnabled(), "Check should be disableable");
        check.setEnabled(true);
        assertTrue(check.isEnabled(), "Check should be re-enableable");
    }

    @Test
    public void testEvaluateWithNullEvent() {
        ServersCheck check = new ServersCheck();
        assertNull(check.evaluateEvent(null), "Should return null for null event");
    }

    @Test
    public void testEvaluateWithInvalidEventType() {
        ServersCheck check = new ServersCheck();
        // Create a null-like event that's not the right type
        Object invalidEvent = new Object();
        assertNull(check.evaluateEvent(invalidEvent), "Should handle invalid event types");
    }

    @Test
    public void testAddConfidence() {
        ServersCheck check = new ServersCheck();
        check.addConfidence(0.5f);
        float avg = check.getAverageConfidence();
        assertTrue(avg > 0, "Average confidence should be positive after adding");
    }

    @Test
    public void testGetAverageConfidence() {
        ServersCheck check = new ServersCheck();
        check.addConfidence(0.3f);
        check.addConfidence(0.7f);
        check.addConfidence(0.5f);
        float avg = check.getAverageConfidence();
        assertEquals(0.5f, avg, "Average confidence should be 0.5f");
    }

    @Test
    public void testGetViolationCount() {
        ServersCheck check = new ServersCheck();
        assertEquals(0, check.getViolationCount(), "Initial violation count should be 0");
        check.incrementViolationCount();
        assertEquals(1, check.getViolationCount(), "Violation count should be 1 after one increment");
    }

    @Test
    public void testGetLastViolationTime() {
        ServersCheck check = new ServersCheck();
        long initialTime = check.getLastViolationTime();
        assertTrue(initialTime > 0, "Last violation time should be positive");
    }

    @Test
    public void testGetLastExecutionTime() {
        ServersCheck check = new ServersCheck();
        long initialTime = check.getLastExecutionTime();
        assertTrue(initialTime > 0, "Last execution time should be positive");
    }

    @Test
    public void testGetExecutionCount() {
        ServersCheck check = new ServersCheck();
        assertEquals(0, check.getExecutionCount(), "Initial execution count should be 0");
        check.incrementExecutionCount();
        assertEquals(1, check.getExecutionCount(), "Execution count should be 1 after one increment");
    }

    @Test
    public void testClone() {
        ServersCheck original = new ServersCheck();
        ServersCheck clone = original.clone();
        assertNotNull(clone, "Cloned check should not be null");
        assertEquals(original.getCheckId(), clone.getCheckId(), "Clone should have same checkId");
        assertEquals(original.isEnabled(), clone.isEnabled(), "Clone should have same enabled state");
    }

    @Test
    public void testCloneDefensiveCopy() {
        ServersCheck original = new ServersCheck();
        original.addConfidence(0.8f);
        ServersCheck clone = original.cloneDefensiveCopy();
        assertNotNull(clone, "Defensive clone should not be null");
        // Modifying clone should not affect original
        clone.addConfidence(0.2f);
        float originalAvg = original.getAverageConfidence();
        float cloneAvg = clone.getAverageConfidence();
        assertTrue(cloneAvg > originalAvg, "Defensive copy should be independent");
    }

    @Test
    public void testAppliesTo() {
        ServersCheck check = new ServersCheck();
        // Test with valid player name
        assertTrue(check.appliesTo("Player1"), "Should apply to player");
        assertTrue(check.appliesTo(""), "Should apply to empty player (global check)");
    }

    @Test
    public void testToString() {
        ServersCheck check = new ServersCheck();
        String str = check.toString();
        assertNotNull(str, "toString should not return null");
        assertTrue(str.length() > 0, "toString should return non-empty string");
        assertTrue(str.contains("servers"), "toString should contain check ID");
    }

    @Test
    public void testSubCheckEvaluation() {
        ServersCheck check = new ServersCheck();
        // Test that sub-checks are accessible
        assertNotNull(check.getSubChecks(), "Should have sub-checks");
        assertTrue(check.getSubChecks().size() > 0, "Should have at least one sub-check");
    }

    @Test
    public void testGetSubCheckCount() {
        ServersCheck check = new ServersCheck();
        int count = check.getSubCheckCount();
        assertTrue(count > 0, "Should have sub-check count > 0");
    }

    @Test
    public void testGetSubCheckIds() {
        ServersCheck check = new ServersCheck();
        Set<String> subCheckIds = check.getSubCheckIds();
        assertNotNull(subCheckIds, "Should return sub-check IDs");
        assertTrue(subCheckIds.size() > 0, "Should have sub-check IDs");
    }

    @Test
    public void testEvaluateWithEntitySpam() {
        ServersCheck check = new ServersCheck();
        // Create entity spam event
        Object entitySpamEvent = check.createEntitySpamEvent(5, 100L);
        assertNotNull(entitySpamEvent, "Should create entity spam event");
        // Evaluate the event
        Object result = check.evaluateEvent(entitySpamEvent);
        // Result should be a DetectionResult or null
    }

    @Test
    public void testEvaluateWithProtocolViolation() {
        ServersCheck check = new ServersCheck();
        // Create protocol violation event
        Object protocolEvent = check.createProtocolViolationEvent("protocol_violation");
        assertNotNull(protocolEvent, "Should create protocol violation event");
        Object result = check.evaluateEvent(protocolEvent);
        assertNotNull(result, "Should produce result for protocol violation");
    }

    @Test
    public void testEvaluateWithFakePlayerPattern() {
        ServersCheck check = new ServersCheck();
        // Create fake player pattern event
        Object fakePlayerEvent = check.createFakePlayerPatternEvent("fake_player_pattern");
        assertNotNull(fakePlayerEvent, "Should create fake player pattern event");
        Object result = check.evaluateEvent(fakePlayerEvent);
        assertNotNull(result, "Should produce result for fake player pattern");
    }

    @Test
    public void testEvaluateWithPacketEntitySpam() {
        ServersCheck check = new ServersCheck();
        // Create packet entity spam event
        Object packetSpamEvent = check.createPacketEntitySpamEvent(10, 50L);
        assertNotNull(packetSpamEvent, "Should create packet entity spam event");
        Object result = check.evaluateEvent(packetSpamEvent);
        assertNotNull(result, "Should produce result for packet entity spam");
    }

    @Test
    public void testEvaluateWithTimingAnomaly() {
        ServersCheck check = new ServersCheck();
        // Create timing anomaly event
        Object timingEvent = check.createTimingAnomalyEvent(150L, 50L);
        assertNotNull(timingEvent, "Should create timing anomaly event");
        Object result = check.evaluateEvent(timingEvent);
        assertNotNull(result, "Should produce result for timing anomaly");
    }
}