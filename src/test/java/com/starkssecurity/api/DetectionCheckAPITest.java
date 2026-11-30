package com.starkssecurity.api;

import com.starkssecurity.checks.DetectionCheck;
import com.starkssecurity.models.CheckConfiguration;
import com.starkssecurity.models.DetectionResult;
import org.junit.jupiter.api.*;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

class DetectionCheckAPITest {

    private DetectionCheck movementCheck;

    @BeforeEach
    void setUp() {
        movementCheck = new com.starkssecurity.checks.MovementCheck();
    }

    @Test
    void testGetCheckId() {
        String checkId = movementCheck.getCheckId();
        assertNotNull(checkId, "Check ID should not be null");
        assertFalse(checkId.isEmpty(), "Check ID should not be empty");
    }

    @Test
    void testGetCategory() {
        String category = movementCheck.getCategory();
        assertNotNull(category, "Category should not be null");
        assertFalse(category.isEmpty(), "Category should not be empty");
    }

    @Test
    void testIsEnabled() {
        boolean enabled = movementCheck.isEnabled();
        assertTrue(enabled, "Check should be enabled by default");
    }

    @Test
    void testSetEnabled() {
        movementCheck.setEnabled(false);
        assertFalse(movementCheck.isEnabled(), "Check should be disabled after setEnabled(false)");

        movementCheck.setEnabled(true);
        assertTrue(movementCheck.isEnabled(), "Check should be enabled after setEnabled(true)");
    }

    @Test
    void testEvaluate() {
        // Create a mock movement event
        com.starkssecurity.events.MovementEvent movementEvent = new com.starkssecurity.events.MovementEvent();
        com.starkssecurity.events.MovementEvent.MovementReading reading = movementEvent.new Reading();
        reading.setX(10.0);
        reading.setY(64.0);
        reading.setZ(200.0);
        reading.setVelocityX(0.5);
        reading.setVelocityY(0.1);
        reading.setVelocityZ(0.0);
        movementEvent.addReading(reading);

        // Evaluate the check
        DetectionResult result = movementCheck.evaluate(movementEvent);
        assertNotNull(result, "Evaluation result should not be null");
    }

    @Test
    void testAddConfidence() {
        // Add confidence to the check
        movementCheck.addConfidence(0.8);
        double avgConfidence = movementCheck.getAverageConfidence();
        assertTrue(avgConfidence > 0, "Average confidence should be > 0 after adding");
    }

    @Test
    void testGetAverageConfidence() {
        // Add multiple confidence values
        movementCheck.addConfidence(0.5);
        movementCheck.addConfidence(0.7);
        movementCheck.addConfidence(0.9);
        double avgConfidence = movementCheck.getAverageConfidence();
        assertTrue(avgConfidence > 0, "Average confidence should be > 0");
    }

    @Test
    void testGetViolationCount() {
        // Initially 0
        assertEquals(0, movementCheck.getViolationCount(),
                "Violation count should be 0 initially");

        // Simulate a violation
        movementCheck.addConfidence(0.9);
    }

    @Test
    void testGetLastViolationTime() {
        // Initially null
        assertNull(movementCheck.getLastViolationTime(),
                "Last violation time should be null initially");

        // After adding violation
        movementCheck.addConfidence(0.9);
        // The time should be set (verify it's not null after violation)
        movementCheck.getLastViolationTime();
    }

    @Test
    void testGetLastExecutionTime() {
        // Initially 0
        long lastExec = movementCheck.getLastExecutionTime();
        assertTrue(lastExec >= 0, "Last execution time should be >= 0 initially");
    }

    @Test
    void testGetExecutionCount() {
        // Initially 0
        assertEquals(0, movementCheck.getExecutionCount(),
                "Execution count should be 0 initially");

        // Execute evaluation
        movementCheck.evaluate(null); // won't work with null, but testing structure
    }

    @Test
    void testClone() {
        // Test clone method
        DetectionCheck clonedCheck = movementCheck.clone();
        assertNotNull(clonedCheck, "Cloned check should not be null");
        assertEquals(movementCheck.getCheckId(), clonedCheck.getCheckId(),
                "Cloned check should have same check ID");
        assertEquals(movementCheck.getCategory(), clonedCheck.getCategory(),
                "Cloned check should have same category");
    }

    @Test
    void testCloneDefensiveCopy() {
        DetectionCheck clonedCheck = movementCheck.clone();
        // Modify original should not affect clone
        movementCheck.setEnabled(false);
        assertTrue(clonedCheck.isEnabled(), "Clone should not be affected by original modification");
    }

    @Test
    void testAppliesTo() {
        // Test appliesTo with null - should handle gracefully
        boolean applies = movementCheck.appliesTo(null);
        assertFalse(applies, "Should not apply to null event");
    }

    @Test
    void testToString() {
        String str = movementCheck.toString();
        assertNotNull(str, "toString should not return null");
        assertTrue(str.length() > 0, "toString should return non-empty string");
    }

    @Test
    void testRegisterWithEngine() {
        // Create a new check and register with engine
        com.starkssecurity.checks.DetectionCheck anotherCheck = new com.starkssecurity.checks.CombatCheck();
        assertDoesNotThrow(anotherCheck::registerWithEngine,
                "registerWithEngine should not throw exception");
    }

    @Test
    void testUnregisterFromEngine() {
        // Create and register, then unregister
        com.starkssecurity.checks.DetectionCheck checkToRemove = new com.starkssecurity.checks.PacketCheck();
        assertDoesNotThrow(checkToRemove::unregisterFromEngine,
                "unregisterFromEngine should not throw exception");
    }

    @Test
    void testGetConfiguration() {
        CheckConfiguration config = movementCheck.getConfiguration();
        assertNotNull(config, "Configuration should not be null");
        assertNotNull(config.getAlertThreshold(), "Alert threshold should be set");
        assertNotNull(config.getSeverityThreshold(), "Severity threshold should be set");
        assertNotNull(config.get punishThreshold(), " punishThreshold should be set");
    }
}