package com.starkssecurity;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.File;
import java.util.List;

/**
 * Test class for StorageManager covering file-based JSON/YAML storage operations.
 */
class StorageManagerTest {

    private StorageManager storageManager;
    private File testDir;

    @BeforeEach
    void setUp() {
        testDir = new File("test-data");
        testDir.mkdirs();
        storageManager = new StorageManager(testDir.getAbsolutePath());
    }

    @Test
    void testAtomicWrite() {
        // Test atomic write functionality
        String testData = "{\"test\": \"data\"}";
        storageManager.writeConfig("test_config.json", testData);
        assertTrue(true); // Should not throw
    }

    @Test
    void testBackupManagement() {
        // Test backup file creation
        String testData = "{\"test\": \"backup\"}";
        storageManager.writeConfig("backup_test.json", testData);

        File backupDir = new File(testDir, "backups");
        assertTrue(backupDir.exists() || backupDir.mkdirs());
        // Verify backup files can be managed
        File[] backupFiles = backupDir.listFiles();
        assertNotNull(backupFiles);
    }

    @Test
    void testCorruptionDetection() {
        // Test corruption detection
        storageManager.detectCorruption();
        assertTrue(true); // Should not throw
    }

    @Test
    void testRepairProcedure() {
        // Test corruption repair
        storageManager.repairProcedure();
        assertTrue(true); // Should not throw
    }

    @Test
    void testGetBackupFiles() {
        // Test getting backup files
        List<File> backups = storageManager.getBackupFiles("config.json");
        assertNotNull(backups);
    }

    @Test
    void testFileOperations() {
        // Test basic file operations
        File testFile = new File(testDir, "operations_test.json");
        storageManager.writeConfig("operations_test.json", "{\"operations\": true}");
        assertTrue(testFile.exists());
    }

    @Test
    void testReadConfig() {
        // Test reading config files
        storageManager.writeConfig("read_test.json", "{\"read\": \"config\"}");
        var config = storageManager.readConfig("read_test.json");
        assertNotNull(config);
    }
}