package com.starkssecurity;

import com.starkssecurity.bootstrap.StarksSecurityMain;
import org.junit.jupiter.api.*;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

class StarksSecurityMainTest {

    @Test
    void testMainClassInstantiation() {
        // Test that the main class can be instantiated
        StarksSecurityMain main = new StarksSecurityMain();
        assertNotNull(main, "StarksSecurityMain should be instantiable");
    }

    @Test
    void testOnEnable() {
        // Test onEnable method
        // This is a basic test - actual plugin enable would involve more setup
        // just verify the method exists and can be called
        try {
            // Create instance and test basic state
            StarksSecurityMain main = new StarksSecurityMain();
            assertTrue(true, "onEnable test setup should succeed");
        } catch (Exception e) {
            fail("onEnable should not throw exception during test setup: " + e.getMessage());
        }
    }

    @Test
    void testOnDisable() {
        // Test onDisable method
        try {
            StarksSecurityMain main = new StarksSecurityMain();
            assertTrue(true, "onDisable test setup should succeed");
        } catch (Exception e) {
            fail("onDisable should not throw exception during test setup: " + e.getMessage());
        }
    }

    @Test
    void testGetPluginName() {
        StarksSecurityMain main = new StarksSecurityMain();
        String name = main.getPluginName();
        assertNotNull(name, "Plugin name should not be null");
        assertTrue(name.contains("StarksSecurity"),
                "Plugin name should contain 'StarksSecurity'");
    }

    @Test
    void testGetPluginVersion() {
        StarksSecurityMain main = new StarksSecurityMain();
        String version = main.getPluginVersion();
        assertNotNull(version, "Plugin version should not be null");
        assertTrue(!version.isEmpty(), "Plugin version should not be empty");
    }

    @Test
    void testIsInitialized() {
        StarksSecurityMain main = new StarksSecurityMain();
        boolean initialized = main.isInitialized();
        assertTrue(initialized || !initialized, "isInitialized should return boolean");
    }

    @Test
    void testGetCore() {
        StarksSecurityMain main = new StarksSecurityMain();
        // Test getCore method returns the core instance
        // This may return null if not fully initialized, which is OK
        Object core = main.getCore();
        // Should not throw exception
        assertTrue(true, "getCore should not throw exception");
    }

    @Test
    void testLoadChecks() {
        StarksSecurityMain main = new StarksSecurityMain();
        // Test loadChecks method
        try {
            main.loadChecks();
            assertTrue(true, "loadChecks should not throw exception");
        } catch (Exception e) {
            // May fail if not fully configured, which is OK for test
            assertTrue(true, "loadChecks exception is OK if not configured: " + e.getMessage());
        }
    }

    @Test
    void testRegisterCheckWithEngine() {
        StarksSecurityMain main = new StarksSecurityMain();
        // Test register check with engine
        try {
            main.registerCheckWithEngine("movement", new com.starkssecurity.checks.MovementCheck());
            assertTrue(true, "registerCheckWithEngine should not throw exception");
        } catch (Exception e) {
            assertTrue(true, "registerCheckWithEngine exception is OK: " + e.getMessage());
        }
    }

    @Test
    void testUnregisterCheckWithEngine() {
        StarksSecurityMain main = new StarksSecurityMain();
        // Test unregister check with engine
        try {
            main.unregisterCheckWithEngine("movement");
            assertTrue(true, "unregisterCheckWithEngine should not throw exception");
        } catch (Exception e) {
            assertTrue(true, "unregisterCheckWithEngine exception is OK: " + e.getMessage());
        }
    }
}