package com.starkssecurity.core.detection;

import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.*;
import java.util.*;

/**
 * Tests for CheckRegistry - registry for checking check existence,
 * registration/unregistration.
 */
public class CheckRegistryTest {

    private CheckRegistry registry;

    @BeforeEach
    public void setUp() {
        registry = new CheckRegistry();
    }

    @AfterEach
    public void tearDown() {
        registry = null;
    }

    @Test
    public void testRegisterAndGetCheck() {
        // Create a test check
        TestDetectionCheck check = new TestDetectionCheck("movement", "MovementCheck");

        // Register the check
        registry.registerCheck(check);

        // Verify it can be retrieved
        DetectionCheck retrieved = registry.getCheck("movement");
        assertNotNull(retrieved, "Check should be retrievable after registration");
        assertEquals("movement", retrieved.getCheckId());
        assertEquals("MovementCheck", retrieved.getCategory());
    }

    @Test
    public void testUnregisterCheck() {
        // Create and register a check
        TestDetectionCheck check = new TestDetectionCheck("combat", "CombatCheck");
        registry.registerCheck(check);

        // Verify it's registered
        assertNotNull(registry.getCheck("combat"), "Check should exist before unregistration");

        // Unregister the check
        registry.unregisterCheck("combat");

        // Verify it's no longer accessible
        assertNull(registry.getCheck("combat"), "Check should be null after unregistration");

        // Verify other checks still work
        TestDetectionCheck check2 = new TestDetectionCheck("movement", "MovementCheck");
        registry.registerCheck(check2);
        assertNotNull(registry.getCheck("movement"), "Other checks should still work");
    }

    @Test
    public void testGetCheckIds() {
        // Register multiple checks
        registry.registerCheck(new TestDetectionCheck("movement", "MovementCheck"));
        registry.registerCheck(new TestDetectionCheck("combat", "CombatCheck"));
        registry.registerCheck(new TestDetectionCheck("packet", "PacketCheck"));

        // Get all check IDs
        Set<String> checkIds = registry.getCheckIds();
        assertTrue(checkIds.contains("movement"), "Should contain movement check");
        assertTrue(checkIds.contains("combat"), "Should contain combat check");
        assertTrue(checkIds.contains("packet"), "Should contain packet check");
        assertEquals(3, checkIds.size(), "Should have exactly 3 checks registered");
    }

    @Test
    public void testGetActiveCheckCount() {
        // Initially no checks
        assertEquals(0, registry.getActiveCheckCount(), "Should have 0 active checks initially");

        // Register checks
        registry.registerCheck(new TestDetectionCheck("movement", "MovementCheck"));
        registry.registerCheck(new TestDetectionCheck("combat", "CombatCheck"));

        assertEquals(2, registry.getActiveCheckCount(), "Should have 2 active checks after registration");

        // Unregister one
        registry.unregisterCheck("movement");

        assertEquals(1, registry.getActiveCheckCount(), "Should have 1 active check after unregistration");
    }

    @Test
    public void testGetCheckNullForUnregistered() {
        // Try to get a check that was never registered
        assertNull(registry.getCheck("nonexistent"), "Should return null for unregistered check");
    }

    @Test
    public void testRegistrationLifecycle() {
        // Register check
        TestDetectionCheck check1 = new TestDetectionCheck("alert", "AlertCheck");
        registry.registerCheck(check1);

        // Verify it exists
        assertNotNull(registry.getCheck("alert"), "Check should exist after registration");

        // Unregister
        registry.unregisterCheck("alert");

        // Verify it's gone
        assertNull(registry.getCheck("alert"), "Check should be null after unregistration");

        // Register again and verify
        registry.registerCheck(check1);
        assertNotNull(registry.getCheck("alert"), "Check should exist after re-registration");
    }

    @Test
    public void testMultipleChecksSameCategory() {
        // Register multiple checks with same category
        registry.registerCheck(new TestDetectionCheck("movement1", "MovementCheck"));
        registry.registerCheck(new TestDetectionCheck("movement2", "MovementCheck"));
        registry.registerCheck(new TestDetectionCheck("movement3", "MovementCheck"));

        Set<String> ids = registry.getCheckIds();
        assertEquals(3, ids.size(), "Should have 3 movement checks");

        // All should be retrievable
        for (String id : ids) {
            DetectionCheck check = registry.getCheck(id);
            assertNotNull(check, "Check " + id + " should be retrievable");
            assertEquals("MovementCheck", check.getCategory());
        }
    }

    @Test
    public void testCheckExists() {
        // Initially no checks exist
        assertFalse(registry.checkExists("anything"), "Check should not exist initially");

        // Register and verify it exists
        registry.registerCheck(new TestDetectionCheck("test", "TestCheck"));
        assertTrue(registry.checkExists("test"), "Check should exist after registration");

        // Unregister and verify it no longer exists
        registry.unregisterCheck("test");
        assertFalse(registry.checkExists("test"), "Check should not exist after unregistration");
    }
}