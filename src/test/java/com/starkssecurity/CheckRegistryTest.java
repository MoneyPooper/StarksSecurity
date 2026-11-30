package com.starkssecurity;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.starkssecurity.checks.DetectionCheck;
import com.starkssecurity.checks.MovementCheck;
import com.starkssecurity.checks.CombatCheck;

/**
 * Test class for CheckRegistry covering registry functionality.
 */
class CheckRegistryTest {

    private CheckRegistry checkRegistry;

    @BeforeEach
    void setUp() {
        checkRegistry = new CheckRegistry();
    }

    @Test
    void testRegisterAndGetCheck() {
        MovementCheck movementCheck = new MovementCheck();
        var registered = checkRegistry.registerAndGetCheck(movementCheck);
        assertNotNull(registered);
        assertEquals("movement", registered.getCheckId());

        var retrieved = checkRegistry.getCheck("movement");
        assertNotNull(retrieved);
        assertEquals("movement", retrieved.getCheckId());
    }

    @Test
    void testUnregisterCheck() {
        MovementCheck movementCheck = new MovementCheck();
        checkRegistry.registerAndGetCheck(movementCheck);
        checkRegistry.unregisterCheck("movement");

        var unregistered = checkRegistry.getCheck("movement");
        assertNull(unregistered);
    }

    @Test
    void testGetCheckIds() {
        MovementCheck mc = new MovementCheck();
        CombatCheck cc = new CombatCheck();
        checkRegistry.registerAndGetCheck(mc);
        checkRegistry.registerAndGetCheck(cc);

        var ids = checkRegistry.getCheckIds();
        assertTrue(ids.contains("movement"));
        assertTrue(ids.contains("combat"));
        assertEquals(2, ids.size());
    }

    @Test
    void testGetActiveCheckCount() {
        assertEquals(0, checkRegistry.getActiveCheckCount());

        MovementCheck mc = new MovementCheck();
        checkRegistry.registerAndGetCheck(mc);
        assertEquals(1, checkRegistry.getActiveCheckCount());

        CombatCheck cc = new CombatCheck();
        checkRegistry.registerAndGetCheck(cc);
        assertEquals(2, checkRegistry.getActiveCheckCount());

        checkRegistry.unregisterCheck("movement");
        assertEquals(1, checkRegistry.getActiveCheckCount());
    }

    @Test
    void testGetCheckNullForUnregistered() {
        assertNull(checkRegistry.getCheck("nonexistent"));
    }

    @Test
    void testRegistrationLifecycle() {
        assertTrue(checkRegistry.checkExists("movement") == false);

        MovementCheck mc = new MovementCheck();
        checkRegistry.registerAndGetCheck(mc);
        assertTrue(checkRegistry.checkExists("movement"));

        checkRegistry.unregisterCheck("movement");
        assertTrue(checkRegistry.checkExists("movement") == false);
    }

    @Test
    void testCheckExists() {
        assertFalse(checkRegistry.checkExists("movement"));

        MovementCheck mc = new MovementCheck();
        checkRegistry.registerAndGetCheck(mc);
        assertTrue(checkRegistry.checkExists("movement"));

        checkRegistry.unregisterCheck("movement");
        assertFalse(checkRegistry.checkExists("movement"));
    }
}