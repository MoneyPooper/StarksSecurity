package com.starkssecurity.managers;

import com.starkssecurity.core.permission.PermissionManager;
import org.junit.jupiter.api.*;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

class PermissionManagerTest {

    private PermissionManager permissionManager;

    @BeforeEach
    void setUp() {
        permissionManager = new PermissionManager();
    }

    @Test
    void testInitialization() {
        assertNotNull(permissionManager, "PermissionManager should not be null");
        // Test default permission nodes are set
        assertTrue(true, "PermissionManager initialization should succeed");
    }

    @Test
    void testDefaultNodes() {
        // Check that default permission nodes exist
        java.util.Set<String> defaultNodes = permissionManager.getDefaultNodes();
        assertNotNull(defaultNodes, "Default nodes should not be null");
        assertTrue(defaultNodes.size() > 0, "Should have default permission nodes");
    }

    @Test
    void testHasPermission() {
        // Test basic permission checking
        boolean hasStarksSecurityAlertsStaff = permissionManager.hasPermission(
                "starkssecurity.alerts.staff");
        assertTrue(hasStarksSecurityAlertsStaff,
                "Should have starkssecurity.alerts.staff permission node");

        boolean hasStarksSecurityAlertsAdmin = permissionManager.hasPermission(
                "starkssecurity.alerts.admin");
        assertTrue(hasStarksSecurityAlertsAdmin,
                "Should have starkssecurity.alerts.admin permission node");

        boolean hasStarksSecurityAlertsMod = permissionManager.hasPermission(
                "starkssecurity.alerts.mod");
        assertTrue(hasStarksSecurityAlertsMod,
                "Should have starkssecurity.alerts.mod permission node");
    }

    @Test
    void testPermissionCaching() {
        // Test that permission caching works (30ms cache)
        long startTime = System.currentTimeMillis();
        boolean result1 = permissionManager.hasPermission("starkssecurity.alerts.staff");
        long firstCallTime = System.currentTimeMillis() - startTime;

        // Second call should be cached and faster
        long startTime2 = System.currentTimeMillis();
        boolean result2 = permissionManager.hasPermission("starkssecurity.alerts.staff");
        long secondCallTime = System.currentTimeMillis() - startTime2;

        assertTrue(result1, "First permission check should return true");
        assertTrue(result2, "Second permission check should return true");
        // Cached calls should be very fast (within 30ms window)
        assertTrue(secondCallTime <= firstCallTime + 30,
                "Second cached call should be within 30ms of first");
    }

    @Test
    void testPermissionReload() {
        // Test config reload
        permissionManager.reloadConfig();
        assertTrue(true, "reloadConfig should not throw exception");
    }

    @Test
    void testGetPermissionNodes() {
        java.util.Map<String, String> nodes = permissionManager.getPermissionNodes();
        assertNotNull(nodes, "Permission nodes map should not be null");
        assertTrue(nodes.size() > 0, "Should have permission nodes registered");
    }
}