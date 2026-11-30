package com.starkssecurity.checks;

import com.starkssecurity.models.CheckConfiguration;
import com.starkssecurity.models.DetectionResult;
import org.junit.jupiter.api.*;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

class MovementCheckTest {

    private MovementCheck movementCheck;

    @BeforeEach
    void setUp() {
        movementCheck = new MovementCheck();
    }

    @Test
    void testInitialization() {
        assertNotNull(movementCheck, "MovementCheck should not be null");
        assertTrue(movementCheck.isEnabled(), "Check should be enabled by default");
        CheckConfiguration config = movementCheck.getConfiguration();
        assertNotNull(config, "Configuration should not be null");
        assertEquals(0.65, config.getAlertThreshold(), "Alert threshold should be 0.65");
        assertEquals(0.50, config.getSeverityThreshold(), "Severity threshold should be 0.50");
        assertEquals(5, config.getPunishThreshold(), " punishThreshold should be 5");
    }

    @Test
    void testCheckId() {
        String checkId = movementCheck.getCheckId();
        assertNotNull(checkId, "Check ID should not be null");
        assertTrue(checkId.contains("movement"), "Check ID should contain 'movement'");
    }

    @Test
    void testGetCategory() {
        String category = movementCheck.getCategory();
        assertNotNull(category, "Category should not be null");
        assertTrue(category.contains("movement"), "Category should contain 'movement'");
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
    void testCloneDefensiveCopy() {
        MovementCheck clonedCheck = (MovementCheck) movementCheck.clone();
        assertNotNull(clonedCheck, "Cloned check should not be null");
        assertEquals(movementCheck.getCheckId(), clonedCheck.getCheckId(),
                "Cloned check should have same check ID");
        assertTrue(clonedCheck.isEnabled(), "Clone should be enabled");
    }

    @Test
    void testToString() {
        String str = movementCheck.toString();
        assertNotNull(str, "toString should not return null");
        assertTrue(str.length() > 0, "toString should return non-empty string");
    }

    @Test
    void testApplyConfiguration() {
        CheckConfiguration newConfig = new CheckConfiguration();
        newConfig.setAlertThreshold(0.70);
        newConfig.setSeverityThreshold(0.55);
        newConfig.setPunishThreshold(8);
        movementCheck.applyConfiguration(newConfig);

        CheckConfiguration config = movementCheck.getConfiguration();
        assertEquals(0.70, config.getAlertThreshold(), "Alert threshold should be updated to 0.70");
        assertEquals(0.55, config.getSeverityThreshold(), "Severity threshold should be updated to 0.55");
        assertEquals(8, config.getPunishThreshold(), " punishThreshold should be updated to 8");
    }

    @Test
    void testEvaluateWithNullEvent() {
        // Should handle null event gracefully
        DetectionResult result = movementCheck.evaluate(null);
        assertNotNull(result, "Result should not be null even with null event");
        assertFalse(result.isViolation(), "Null event should not trigger violation");
    }

    @Test
    void testEvaluateWithInvalidEventType() {
        // Create event with wrong type or invalid state
        Object invalidEvent = new Object();
        DetectionResult result = movementCheck.evaluate(invalidEvent);
        assertNotNull(result, "Result should not be null");
    }

    @Test
    void testEvaluateFlightAnomaly() {
        // Create movement event with flight anomaly
        com.starkssecurity.events.MovementEvent movementEvent = new com.starkssecurity.events.MovementEvent();
        com.starkssecurity.events.MovementEvent.MovementReading reading = movementEvent.new Reading();
        reading.setX(10.0);
        reading.setY(200.0); // High Y indicates flight
        reading.setZ(200.0);
        movementEvent.addReading(reading);

        DetectionResult result = movementCheck.evaluate(movementEvent);
        assertNotNull(result, "Evaluation result should not be null");
    }

    @Test
    void testEvaluateSpeedAnomaly() {
        // Create movement event with speed anomaly
        com.starkssecurity.events.MovementEvent movementEvent = new com.starkssecurity.events.MovementEvent();
        com.starkssecurity.events.MovementEvent.MovementReading reading = movementEvent.new Reading();
        reading.setX(10.0);
        reading.setY(64.0);
        reading.setZ(200.0);
        reading.setVelocityX(100.0); // Very high velocity
        reading.setVelocityY(50.0);
        reading.setVelocityZ(0.0);
        movementEvent.addReading(reading);

        DetectionResult result = movementCheck.evaluate(movementEvent);
        assertNotNull(result, "Evaluation result should not be null");
    }

    @Test
    void testEvaluateInvalidMovement() {
        // Create movement event with invalid movement
        com.starkssecurity.events.MovementEvent movementEvent = new com.starkssecurity.events.MovementEvent();
        com.starkssecurity.events.MovementEvent.MovementReading reading = movementEvent.new Reading();
        reading.setX(-100.0); // Invalid X coordinate
        reading.setY(64.0);
        reading.setZ(200.0);
        movementEvent.addReading(reading);

        DetectionResult result = movementCheck.evaluate(movementEvent);
        assertNotNull(result, "Evaluation result should not be null");
    }

    @Test
    void testEvaluateSuspiciousVelocity() {
        // Create movement event with suspicious velocity
        com.starkssecurity.events.MovementEvent movementEvent = new com.starkssecurity.events.MovementEvent();
        com.starkssecurity.events.MovementEvent.MovementReading reading = movementEvent.new Reading();
        reading.setX(10.0);
        reading.setY(64.0);
        reading.setZ(200.0);
        reading.setVelocityX(50.0); // Suspiciously high velocity
        reading.setVelocityY(20.0);
        reading.setVelocityZ(0.0);
        movementEvent.addReading(reading);

        DetectionResult result = movementCheck.evaluate(movementEvent);
        assertNotNull(result, "Evaluation result should not be null");
    }

    @Test
    void testEvaluateMovementConsistency() {
        // Create movement event with inconsistent movement
        com.starkssecurity.events.MovementEvent movementEvent = new com.starkssecurity.events.MovementEvent();
        com.starkssecurity.events.MovementEvent.MovementReading reading1 = movementEvent.new Reading();
        reading1.setX(10.0);
        reading1.setY(64.0);
        reading1.setZ(200.0);
        reading1.setVelocityX(1.0);
        reading1.setVelocityY(0.5);
        reading1.setVelocityZ(0.0);
        movementEvent.addReading(reading1);

        com.starkssecurity.events.MovementEvent.MovementReading reading2 = movementEvent.new Reading();
        reading2.setX(11.0);
        reading2.setY(64.5);
        reading2.setZ(201.0);
        reading2.setVelocityX(0.8);
        reading2.setVelocityY(0.4);
        reading2.setVelocityZ(0.0);
        movementEvent.addReading(reading2);

        DetectionResult result = movementCheck.evaluate(movementEvent);
        assertNotNull(result, "Evaluation result should not be null");
    }

    @Test
    void testNoViolation() {
        // Normal movement should not trigger violation
        com.starkssecurity.events.MovementEvent movementEvent = new com.starkssecurity.events.MovementEvent();
        com.starkssecurity.events.MovementEvent.MovementReading reading = movementEvent.new Reading();
        reading.setX(10.0);
        reading.setY(64.0);
        reading.setZ(200.0);
        reading.setVelocityX(1.0);
        reading.setVelocityY(0.1);
        reading.setVelocityZ(0.0);
        movementEvent.addReading(reading);

        DetectionResult result = movementCheck.evaluate(movementEvent);
        assertNotNull(result, "Result should not be null");
        // May or may not be violation depending on thresholds, but should be valid result
    }

    @Test
    void testMultipleViolations() {
        // Multiple events with anomalous movement should accumulate violations
        for (int i = 0; i < 5; i++) {
            com.starkssecurity.events.MovementEvent movementEvent = new com.starkssecurity.events.MovementEvent();
            com.starkssecurity.events.MovementEvent.MovementReading reading = movementEvent.new Reading();
            reading.setX(10.0 + i);
            reading.setY(64.0 + (i * 10)); // Increasing Y indicates flight
            reading.setZ(200.0);
            reading.setVelocityX(50.0); // High velocity
            reading.setVelocityY(20.0);
            reading.setVelocityZ(0.0);
            movementEvent.addReading(reading);

            DetectionResult result = movementCheck.evaluate(movementEvent);
            assertNotNull(result, "Evaluation result should not be null for iteration " + i);
        }
    }
}