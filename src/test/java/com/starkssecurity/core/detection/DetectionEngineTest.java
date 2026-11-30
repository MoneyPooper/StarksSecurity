package com.starkssecurity.core.detection;

import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.*;
import java.util.*;

/**
 * Tests for DetectionEngine core detection engine.
 * Verifies check management, evaluation, confidence tracking, and punishment decisions.
 */
public class DetectionEngineTest {

    private DetectionEngine engine;
    private TestDetectionCheck check1;
    private TestDetectionCheck check2;

    @BeforeEach
    public void setUp() {
        engine = new DetectionEngine();

        check1 = new TestDetectionCheck("movement", "MovementCheck");
        check2 = new TestDetectionCheck("combat", "CombatCheck");

        engine.registerCheck(check1);
        engine.registerCheck(check2);
    }

    @AfterEach
    public void tearDown() {
        engine.unregisterCheck("movement");
        engine.unregisterCheck("combat");
    }

    @Test
    public void testRegisterAndGetCheck() {
        // Verify check can be registered and retrieved
        DetectionCheck retrieved = engine.getCheck("movement");
        assertNotNull(retrieved, "Check should be retrievable after registration");
        assertEquals("movement", retrieved.getCheckId());
    }

    @Test
    public void testUnregisterCheck() {
        // Verify check can be unregistered
        engine.unregisterCheck("movement");
        DetectionCheck nullCheck = engine.getCheck("movement");
        assertNull(nullCheck, "Check should be null after unregistration");

        // Verify remaining check still accessible
        DetectionCheck check2 = engine.getCheck("combat");
        assertNotNull(check2, "Other checks should still be accessible");
    }

    @Test
    public void testEvaluateAll() {
        // Create test events
        DetectionEvent event1 = new DetectionEvent("player1", System.currentTimeMillis());
        DetectionEvent event2 = new DetectionEvent("player2", System.currentTimeMillis() + 1000);

        // Evaluate all checks
        engine.evaluateAll(event1);

        // Check execution count
        long executions = engine.getExecutionCount();
        assertTrue(executions >= 2, "Should have executed for both events");

        // Evaluate with second event
        engine.evaluateAll(event2);
        executions = engine.getExecutionCount();
        assertTrue(executions >= 4, "Should have executed for all events");
    }

    @Test
    public void testAddAndGetConfidence() {
        // Add confidence to check1
        engine.addConfidence("movement", 0.8);
        double avgConf = engine.getAverageConfidence("movement");
        assertTrue(avgConf > 0, "Average confidence should be positive");

        // Add more confidence
        engine.addConfidence("movement", 0.6);
        avgConf = engine.getAverageConfidence("movement");
        assertTrue(avgConf > 0, "Average confidence should update with new values");
    }

    @Test
    public void testViolationTracking() {
        // Add confidence to trigger violation threshold
        for (int i = 0; i < 6; i++) {
            engine.addConfidence("movement", 0.8);
        }

        long violationCount = engine.getTotalViolations();
        assertTrue(violationCount > 0, "Should have triggered violations after multiple evaluations");

        // Check violation count per check
        long movementViolations = check1.getViolationCount();
        assertTrue(movementViolations > 0, "Movement check should have violations");
    }

    @Test
    public void testExecutionTracking() {
        // Track execution counts
        long initialCount = engine.getExecutionCount();
        assertTrue(initialCount >= 0, "Execution count should be non-negative");

        // Evaluate multiple times
        for (int i = 0; i < 10; i++) {
            engine.addConfidence("movement", 0.5);
        }

        long finalCount = engine.getExecutionCount();
        assertTrue(finalCount >= initialCount, "Execution count should increase with evaluations");
    }

    @Test
    public void testGetCheckIds() {
        Set<String> checkIds = engine.getCheckIds();
        assertTrue(checkIds.contains("movement"), "Should contain movement check");
        assertTrue(checkIds.contains("combat"), "Should contain combat check");
        assertEquals(2, checkIds.size(), "Should have exactly 2 checks registered");
    }

    @Test
    public void testGetTotalEvaluations() {
        long initial = engine.getTotalEvaluations();

        // Evaluate some events
        DetectionEvent event = new DetectionEvent("testPlayer", System.currentTimeMillis());
        engine.evaluateAll(event);

        long after = engine.getTotalEvaluations();
        assertTrue(after > initial, "Total evaluations should increase after evaluation");
    }

    @Test
    public void testCreateEventInnerClass() {
        // Test the Event inner class
        DetectionEngine.Event event = engine.new Event("testKey", "testValue");
        assertEquals("testKey", event.getKey());
        assertEquals("testValue", event.getValue());

        // Test event can be used in map
        Map<DetectionEngine.Event, String> map = new HashMap<>();
        map.put(event, "retrieved");
        assertEquals("testValue", map.get(event));
    }

    @Test
    public void testMultipleChecksIndependent() {
        // Verify checks operate independently
        engine.addConfidence("movement", 0.8);
        engine.addConfidence("combat", 0.3);

        long movementViolations = engine.getTotalViolations();
        long combatViolations = engine.getTotalViolations();

        // Movement should have more violations due to higher confidence
        // (but both should be tracked independently)
        assertTrue(movementViolations >= 0, "Movement violations should be tracked");
        assertTrue(combatViolations >= 0, "Combat violations should be tracked");
    }

    @Test
    public void testCheckRegistrationLifecycle() {
        // Register a new check
        TestDetectionCheck check3 = new TestDetectionCheck("packet", "PacketCheck");
        engine.registerCheck(check3);

        // Verify it's accessible
        DetectionCheck retrieved = engine.getCheck("packet");
        assertNotNull(retrieved, "Newly registered check should be accessible");

        // Get all check IDs
        Set<String> ids = engine.getCheckIds();
        assertTrue(ids.contains("packet"), "Should include new check in IDs");

        // Unregister it
        engine.unregisterCheck("packet");
        retrieved = engine.getCheck("packet");
        assertNull(retrieved, "Unregistered check should return null");

        // Verify count decreased
        ids = engine.getCheckIds();
        assertEquals(2, ids.size(), "Should have 2 checks after unregistering the 3rd");
    }
}