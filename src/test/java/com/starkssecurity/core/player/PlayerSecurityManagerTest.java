package com.starkssecurity.core.player;

import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.*;
import java.util.*;

/**
 * Tests for PlayerSecurityManager - player state tracking with bounded histories
 * and scheduled decay tasks.
 */
public class PlayerSecurityManagerTest {

    private PlayerSecurityManager playerManager;
    private String testPlayerUuid = "test-player-uuid-12345";

    @BeforeEach
    public void setUp() {
        // Create PlayerSecurityManager with test config
        playerManager = new PlayerSecurityManager();
    }

    @AfterEach
    public void tearDown() {
        playerManager = null;
    }

    @Test
    public void testTrackPlayer() {
        // Track a new player
        boolean tracked = playerManager.trackPlayer(testPlayerUuid, "TestPlayer");
        assertTrue(tracked, "Player should be tracked successfully");

        // Verify player is now tracked
        PlayerSecurityData data = playerManager.getSecurityStatus(testPlayerUuid);
        assertNotNull(data, "Player security data should be available after tracking");
        assertEquals("TestPlayer", data.getPlayerName());
    }

    @Test
    public void testAddAndGetReading() {
        // Track player first
        playerManager.trackPlayer(testPlayerUuid, "TestPlayer");

        // Add movement reading
        MovementReading reading = new MovementReading();
        reading.setX(100.0);
        reading.setY(64.0);
        reading.setZ(200.0);
        reading.setVelocityX(0.1);
        reading.setVelocityY(0.0);
        reading.setVelocityZ(0.1);

        boolean added = playerManager.addReading(testPlayerUuid, reading);
        assertTrue(added, "Reading should be added successfully");

        // Verify reading was stored
        PlayerSecurityData data = playerManager.getSecurityStatus(testPlayerUuid);
        assertNotNull(data, "Player data should exist after adding reading");

        // Check that the reading history has entries
        assertTrue(data.getReadingCount() > 0, "Should have at least 1 reading");
    }

    @Test
    public void testBoundedHistory() {
        // Track player
        playerManager.trackPlayer(testPlayerUuid, "TestPlayer");

        // Add multiple readings (more than the bounded history size)
        for (int i = 0; i < 60; i++) {
            MovementReading reading = new MovementReading();
            reading.setX(100.0 + i);
            reading.setY(64.0);
            reading.setZ(200.0 + i);
            reading.setVelocityX(0.1f);
            reading.setVelocityY(0.0f);
            reading.setVelocityZ(0.1f);
            playerManager.addReading(testPlayerUuid, reading);
        }

        // History should be bounded (max 50 entries for movement)
        PlayerSecurityData data = playerManager.getSecurityStatus(testPlayerUuid);
        assertNotNull(data, "Player data should exist");
        // Bounded history means oldest entries are removed
        // Count should not exceed the maximum
        assertTrue(data.getReadingCount() <= 50,
                "Movement reading history should be bounded at 50 entries, got: " + data.getReadingCount());
    }

    @Test
    public void testGetLastReading() {
        // Track player
        playerManager.trackPlayer(testPlayerUuid, "TestPlayer");

        // Add readings
        for (int i = 0; i < 5; i++) {
            MovementReading reading = new MovementReading();
            reading.setX(100.0 + i);
            reading.setY(64.0);
            reading.setZ(200.0 + i);
            reading.setVelocityX(0.1f);
            reading.setVelocityY(0.0f);
            reading.setVelocityZ(0.1f);
            playerManager.addReading(testPlayerUuid, reading);
        }

        // Get the last reading
        MovementReading lastReading = playerManager.getLastReading(testPlayerUuid);
        assertNotNull(lastReading, "Last reading should be available");
        assertEquals(104.0, lastReading.getX(), 0.01, "Last X should be 104.0 (5th reading)");
    }

    @Test
    public void testReadingCount() {
        // Track player
        playerManager.trackPlayer(testPlayerUuid, "TestPlayer");

        // Initially no readings
        PlayerSecurityData data = playerManager.getSecurityStatus(testPlayerUuid);
        assertNotNull(data, "Player data should exist");
        assertEquals(0, data.getReadingCount(), "Should have 0 readings initially");

        // Add some readings
        for (int i = 0; i < 3; i++) {
            MovementReading reading = new MovementReading();
            reading.setX(100.0 + i);
            reading.setY(64.0);
            reading.setZ(200.0 + i);
            reading.setVelocityX(0.1f);
            reading.setVelocityY(0.0f);
            reading.setVelocityZ(0.1f);
            playerManager.addReading(testPlayerUuid, reading);
        }

        // Check count
        data = playerManager.getSecurityStatus(testPlayerUuid);
        assertEquals(3, data.getReadingCount(), "Should have 3 readings after adding 3");
    }

    @Test
    public void testHasModifier() {
        // Track player
        playerManager.trackPlayer(testPlayerUuid, "TestPlayer");

        // Add reading with modifier
        MovementReading reading = new MovementReading();
        reading.setX(100.0);
        reading.setY(64.0);
        reading.setZ(200.0);
        reading.setVelocityX(0.1f);
        reading.setVelocityY(0.0f);
        reading.setVelocityZ(0.1f);
        reading.setModifier(true);

        playerManager.addReading(testPlayerUuid, reading);

        // Check hasModifier
        boolean hasMod = playerManager.hasModifier(testPlayerUuid);
        assertTrue(hasMod, "Player should have modifier set after adding reading with modifier");
    }

    @Test
    public void testCurrentSeverity() {
        // Track player
        playerManager.trackPlayer(testPlayerUuid, "TestPlayer");

        // Initially no severity
        PlayerSecurityData data = playerManager.getSecurityStatus(testPlayerUuid);
        assertNotNull(data, "Player data should exist");
        // Default severity should be NONE or similar

        // Add some violation data to trigger severity
        for (int i = 0; i < 5; i++) {
            MovementReading reading = new MovementReading();
            reading.setX(100.0 + i);
            reading.setY(64.0);
            reading.setZ(200.0 + i);
            reading.setVelocityX(0.5f); // High velocity may trigger severity
            reading.setVelocityY(0.0f);
            reading.setVelocityZ(0.5f);
            playerManager.addReading(testPlayerUuid, reading);
        }

        data = playerManager.getSecurityStatus(testPlayerUuid);
        assertNotNull(data.getCurrentSeverity(), "Current severity should be set after violations");
    }

    @Test
    public void testDetectionHistory() {
        // Track player
        playerManager.trackPlayer(testPlayerUuid, "TestPlayer");

        // Add detection results
        for (int i = 0; i < 3; i++) {
            DetectionResult result = new DetectionResult();
            result.setViolation(true);
            result.setCheckId("movement");
            result.setConfidence(0.8 + (i * 0.1));
            result.setSeverity(0.5 + (i * 0.1));
            result.setDescription("Test violation " + i);
            playerManager.addDetectionResult(testPlayerUuid, result);
        }

        // Verify detection history
        Map<Long, DetectionResult> history = playerManager.getDetectionHistory(testPlayerUuid);
        assertNotNull(history, "Detection history should be available");
        assertTrue(history.size() >= 3, "Should have at least 3 detection results in history");
    }

    @Test
    public void testTotalViolations() {
        // Track player
        playerManager.trackPlayer(testPlayerUuid, "TestPlayer");

        // Add some violation detection results
        for (int i = 0; i < 5; i++) {
            DetectionResult result = new DetectionResult();
            result.setViolation(true);
            result.setCheckId("movement");
            result.setConfidence(0.8);
            result.setSeverity(0.5);
            result.setDescription("Test violation " + i);
            playerManager.addDetectionResult(testPlayerUuid, result);
        }

        // Get total violations for this player
        long total = playerManager.getTotalViolations(testPlayerUuid);
        assertTrue(total >= 5, "Should have at least 5 total violations for player");
    }

    @Test
    public void testPlayerCount() {
        // Initially no players
        long initialCount = playerManager.getPlayerCount();
        assertTrue(initialCount >= 0, "Player count should be non-negative");

        // Track some players
        playerManager.trackPlayer("player-1", "PlayerOne");
        playerManager.trackPlayer("player-2", "PlayerTwo");
        playerManager.trackPlayer("player-3", "PlayerThree");

        long afterCount = playerManager.getPlayerCount();
        assertTrue(afterCount >= 3, "Player count should be at least 3 after tracking 3 players");
    }

    @Test
    public void testIsUnderInvestigation() {
        // Initially not under investigation
        boolean underInvestigation = playerManager.isUnderInvestigation(testPlayerUuid);
        assertFalse(underInvestigation, "Player should not be under investigation initially");

        // Mark as under investigation
        playerManager.markUnderInvestigation(testPlayerUuid, true);
        underInvestigation = playerManager.isUnderInvestigation(testPlayerUuid);
        assertTrue(underInvestigation, "Player should be under investigation after marking");
    }

    @Test
    public void testMultiplePlayersIndependent() {
        // Track multiple players
        playerManager.trackPlayer("player-1", "PlayerOne");
        playerManager.trackPlayer("player-2", "PlayerTwo");
        playerManager.trackPlayer("player-3", "PlayerThree");

        // Add readings to different players
        for (int i = 0; i < 3; i++) {
            MovementReading reading1 = new MovementReading();
            reading1.setX(100.0 + i);
            reading1.setY(64.0);
            reading1.setZ(200.0 + i);
            reading1.setVelocityX(0.1f);
            reading1.setVelocityY(0.0f);
            reading1.setVelocityZ(0.1f);
            playerManager.addReading("player-1", reading1);

            MovementReading reading2 = new MovementReading();
            reading2.setX(200.0 + i);
            reading2.setY(64.0);
            reading2.setZ(300.0 + i);
            reading2.setVelocityX(0.2f);
            reading2.setVelocityY(0.0f);
            reading2.setVelocityZ(0.2f);
            playerManager.addReading("player-2", reading2);
        }

        // Verify players have independent data
        PlayerSecurityData data1 = playerManager.getSecurityStatus("player-1");
        PlayerSecurityData data2 = playerManager.getSecurityStatus("player-2");

        assertNotNull(data1, "Player 1 data should exist");
        assertNotNull(data2, "Player 2 data should exist");
        assertNotEquals(data1.getPlayerName(), data2.getPlayerName(), "Players should have different names");
    }
}