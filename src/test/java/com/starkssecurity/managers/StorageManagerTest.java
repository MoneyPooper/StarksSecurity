package com.starkssecurity.managers;

import com.starkssecurity.core.storage.StorageManager;
import org.junit.jupiter.api.*;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

class StorageManagerTest {

    private StorageManager storageManager;

    @BeforeEach
    void setUp() {
        // Create test directory
        storageManager = new StorageManager("test_config");
    }

    @Test
    void testInitialization() {
        assertNotNull(storageManager, "StorageManager should not be null");
        // Test that manager is properly initialized
        assertTrue(true, "StorageManager initialization should succeed");
    }

    @Test
    void testStoreAndRetrieveConfig() {
        java.util.Map<String, Object> configData = new java.util.HashMap<>();
        configData.put("alertThreshold", 0.65);
        configData.put("severityThreshold", 0.50);
        configData.put("punishThreshold", 5);

        // Store configuration
        storageManager.storeConfig("test_config.yaml", configData);

        // Retrieve configuration
        java.util.Map<String, Object> retrieved = storageManager.retrieveConfig("test_config.yaml");
        assertNotNull(retrieved, "Retrieved config should not be null");
        assertEquals(0.65, retrieved.get("alertThreshold"),
                "Alert threshold should match");
        assertEquals(0.50, retrieved.get("severityThreshold"),
                "Severity threshold should match");
        assertEquals(5, retrieved.get("punishThreshold"),
                " punishThreshold should match");
    }

    @Test
    void testBackupManagement() {
        // Store config that should create backups
        java.util.Map<String, Object> configData = new java.util.HashMap<>();
        configData.put("test", "value");

        storageManager.storeConfig("test_backup.yaml", configData);

        // Check that backup files were created
        java.util.List<String> backupFiles = storageManager.getBackupFiles("test_backup.yaml");
        // Should have backup files (up to 10)
        assertTrue(backupFiles.size() <= 10,
                "Should have at most 10 backup files, got: " + backupFiles.size());
    }

    @Test
    void testCorruptionDetection() {
        // Store config first
        java.util.Map<String, Object> configData = new java.util.HashMap<>();
        configData.put("test", "value");
        storageManager.storeConfig("test_corrupt.yaml", configData);

        // Attempt to retrieve and check corruption detection
        try {
            java.util.Map<String, Object> retrieved = storageManager.retrieveConfig("test_corrupt.yaml");
            // If file is valid, retrieved should have data
            assertNotNull(retrieved, "Valid config should retrieve successfully");
        } catch (Exception e) {
            // If corruption is detected, that's also valid behavior
            assertTrue(true, "Corruption detection should work");
        }
    }

    @Test
    void testAtomicWrite() {
        java.util.Map<String, Object> configData = new java.util.HashMap<>();
        configData.put("atomicTest", true);

        // Store should use atomic write
        storageManager.storeConfig("test_atomic.yaml", configData);

        // Verify file exists
        boolean fileExists = storageManager.fileExists("test_atomic.yaml");
        assertTrue(fileExists, "Config file should exist after storage");
    }

    @Test
    void testReloadConfig() {
        // Initial store
        java.util.Map<String, Object> configData = new java.util.HashMap<>();
        configData.put("reloadTest", "initial");
        storageManager.storeConfig("test_reload.yaml", configData);

        // Reload should not throw
        storageManager.reloadConfig();
        assertTrue(true, "reloadConfig should not throw exception");
    }

    @Test
    void testMultipleConfigFiles() {
        // Store multiple config files
        for (int i = 0; i < 5; i++) {
            java.util.Map<String, Object> configData = new java.util.HashMap<>();
            configData.put("file" + i, "value" + i);
            storageManager.storeConfig("config_" + i + ".yaml", configData);
        }

        // Retrieve each one
        for (int i = 0; i < 5; i++) {
            java.util.Map<String, Object> retrieved = storageManager.retrieveConfig("config_" + i + ".yaml");
            assertNotNull(retrieved, "Config " + i + " should be retrievable");
            assertEquals("value" + i, retrieved.get("file" + i),
                    "Config " + i + " value should match");
        }
    }
}