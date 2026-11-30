package com.starkssecurity.checks;

import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;
import com.starkssecurity.checks.BotCheck;

/**
 * Test suite for BotCheck.
 * Contains comprehensive tests for check initialization, configuration,
 * evaluation, and standard API methods.
 */
public class BotCheckTest {

    @Test
    public void testInitialization() {
        BotCheck check = new BotCheck();
        assertNotNull(check, "Check should be instantiable");
        assertNotNull(check.getCheckId(), "Check should have a checkId");
        assertFalse(check.getCheckId().isEmpty(), "Check ID should not be empty");
    }

    @Test
    public void testCheckId() {
        BotCheck check = new BotCheck();
        assertEquals("bot", check.getCheckId(), "Check ID should be 'bot'");
    }

    @Test
    public void testCategory() {
        BotCheck check = new BotCheck();
        assertEquals("bot", check.getCategory(), "Check category should be 'bot'");
    }

    @Test
    public void testIsEnabledByDefault() {
        BotCheck check = new BotCheck();
        assertTrue(check.isEnabled(), "Check should be enabled by default");
    }

    @Test
    public void testSetEnabled() {
        BotCheck check = new BotCheck();
        check.setEnabled(false);
        assertFalse(check.isEnabled(), "Check should be disableable");
        check.setEnabled(true);
        assertTrue(check.isEnabled(), "Check should be re-enableable");
    }

    @Test
    public void testEvaluateWithNullEvent() {
        BotCheck check = new BotCheck();
        assertNull(check.evaluateEvent(null), "Should return null for null event");
    }

    @Test
    public void testEvaluateWithInvalidEventType() {
        BotCheck check = new BotCheck();
        // Create a null-like event that's not the right type
        Object invalidEvent = new Object();
        assertNull(check.evaluateEvent(invalidEvent), "Should handle invalid event types");
    }

    @Test
    public void testAddConfidence() {
        BotCheck check = new BotCheck();
        check.addConfidence(0.5f);
        float avg = check.getAverageConfidence();
        assertTrue(avg > 0, "Average confidence should be positive after adding");
    }

    @Test
    public void testGetAverageConfidence() {
        BotCheck check = new BotCheck();
        check.addConfidence(0.3f);
        check.addConfidence(0.7f);
        check.addConfidence(0.5f);
        float avg = check.getAverageConfidence();
        assertEquals(0.5f, avg, "Average confidence should be 0.5f");
    }

    @Test
    public void testGetViolationCount() {
        BotCheck check = new BotCheck();
        assertEquals(0, check.getViolationCount(), "Initial violation count should be 0");
        check.incrementViolationCount();
        assertEquals(1, check.getViolationCount(), "Violation count should be 1 after one increment");
    }

    @Test
    public void testGetLastViolationTime() {
        BotCheck check = new BotCheck();
        long initialTime = check.getLastViolationTime();
        assertTrue(initialTime > 0, "Last violation time should be positive");
    }

    @Test
    public void testGetLastExecutionTime() {
        BotCheck check = new BotCheck();
        long initialTime = check.getLastExecutionTime();
        assertTrue(initialTime > 0, "Last execution time should be positive");
    }

    @Test
    public void testGetExecutionCount() {
        BotCheck check = new BotCheck();
        assertEquals(0, check.getExecutionCount(), "Initial execution count should be 0");
        check.incrementExecutionCount();
        assertEquals(1, check.getExecutionCount(), "Execution count should be 1 after one increment");
    }

    @Test
    public void testClone() {
        BotCheck original = new BotCheck();
        BotCheck clone = original.clone();
        assertNotNull(clone, "Cloned check should not be null");
        assertEquals(original.getCheckId(), clone.getCheckId(), "Clone should have same checkId");
        assertEquals(original.isEnabled(), clone.isEnabled(), "Clone should have same enabled state");
    }

    @Test
    public void testCloneDefensiveCopy() {
        BotCheck original = new BotCheck();
        original.addConfidence(0.8f);
        BotCheck clone = original.cloneDefensiveCopy();
        assertNotNull(clone, "Defensive clone should not be null");
        // Modifying clone should not affect original
        clone.addConfidence(0.2f);
        float originalAvg = original.getAverageConfidence();
        float cloneAvg = clone.getAverageConfidence();
        assertTrue(cloneAvg > originalAvg, "Defensive copy should be independent");
    }

    @Test
    public void testAppliesTo() {
        BotCheck check = new BotCheck();
        // Test with valid player name
        assertTrue(check.appliesTo("Player1"), "Should apply to player");
        assertTrue(check.appliesTo(""), "Should apply to empty player (global check)");
    }

    @Test
    public void testToString() {
        BotCheck check = new BotCheck();
        String str = check.toString();
        assertNotNull(str, "toString should not return null");
        assertTrue(str.length() > 0, "toString should return non-empty string");
        assertTrue(str.contains("bot"), "toString should contain check ID");
    }

    @Test
    public void testSubCheckEvaluationInteraction() {
        BotCheck check = new BotCheck();
        // Test interaction sub-check
        assertNotNull(check.getSubChecks(), "Should have sub-checks");
        assertTrue(check.getSubChecks().size() > 0, "Should have at least one sub-check");

        // Test interaction pattern evaluation
        Object interactionEvent = check.createInteractionPatternEvent("suspicious_interaction");
        assertNotNull(interactionEvent, "Should create interaction pattern event");
        Object result = check.evaluateEvent(interactionEvent);
        assertNotNull(result, "Should produce result for interaction pattern");
    }

    @Test
    public void testSubCheckEvaluationMovement() {
        BotCheck check = new BotCheck();
        // Test movement sub-check
        Object movementEvent = check.createMovementPatternEvent("suspicious_movement");
        assertNotNull(movementEvent, "Should create movement pattern event");
        Object result = check.evaluateEvent(movementEvent);
        assertNotNull(result, "Should produce result for movement pattern");
    }

    @Test
    public void testSubCheckEvaluationInventory() {
        BotCheck check = new BotCheck();
        // Test inventory sub-check
        Object inventoryEvent = check.createInventoryPatternEvent("suspicious_inventory");
        assertNotNull(inventoryEvent, "Should create inventory pattern event");
        Object result = check.evaluateEvent(inventoryEvent);
        assertNotNull(result, "Should produce result for inventory pattern");
    }

    @Test
    public void testSubCheckEvaluationChat() {
        BotCheck check = new BotCheck();
        // Test chat sub-check
        Object chatEvent = check.createChatPatternEvent("suspicious_chat");
        assertNotNull(chatEvent, "Should create chat pattern event");
        Object result = check.evaluateEvent(chatEvent);
        assertNotNull(result, "Should produce result for chat pattern");
    }

    @Test
    public void testSubCheckEvaluationTiming() {
        BotCheck check = new BotCheck();
        // Test timing sub-check
        Object timingEvent = check.createTimingEvent("suspicious_timing");
        assertNotNull(timingEvent, "Should create timing event");
        Object result = check.evaluateEvent(timingEvent);
        assertNotNull(result, "Should produce result for timing pattern");
    }
}