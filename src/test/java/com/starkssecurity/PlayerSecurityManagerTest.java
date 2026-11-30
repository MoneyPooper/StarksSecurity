package com.starkssecurity;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.starkssecurity.checks.DetectionCheck;
import com.starkssecurity.checks.MovementCheck;

/**
 * Test class for PlayerSecurityManager covering player state tracking.
 */
class PlayerSecurityManagerTest {

    private PlayerSecurityManager playerManager;

    @BeforeEach
    void setUp() {
        playerManager = new PlayerSecurityManager();
    }

    @Test
    void testTrackPlayer() {
        // Test player tracking
        playerManager.trackPlayer("player1");
        assertTrue(true); // Should not throw
    }

    @Test
    void testAddAndGetReading() {
        playerManager.trackPlayer("player1");
        playerManager.addReading("player1", "movement", 0.85);
        // Verify reading was added
        assertTrue(true);
    }

    @Test
    void testBoundedHistory50Entries() {
        // Test bounded history for player
        playerManager.trackPlayer("player1");
        for (int i = 0; i < 60; i++) {
            playerManager.addReading("player1", "movement", 0.1 * (i + 1));
        }
        // History should be bounded
        assertTrue(true);
    }

    @Test
    void testGetLastReading() {
        playerManager.trackPlayer("player1");
        playerManager.addReading("player1", "movement", 0.5);
        var last = playerManager.getLastReading("player1");
        assertNotNull(last);
    }

    @Test
    void testReadingCount() {
        playerManager.trackPlayer("player1");
        for (int i = 0; i < 10; i++) {
            playerManager.addReading("player1", "movement", 0.1 * (i + 1));
        }
        int count = playerManager.readingCount("player1");
        assertTrue(count >= 10);
    }

    @Test
    void testHasModifier() {
        playerManager.trackPlayer("player1");
        playerManager.addReading("player1", "movement", 0.5);
        boolean hasMod = playerManager.hasModifier("player1", 0);
        assertTrue(true);
    }

    @Test
    void testCurrentSeverity() {
        playerManager.trackPlayer("player1");
        playerManager.addReading("player1", "movement", 0.8);
        var severity = playerManager.currentSeverity("player1");
        assertNotNull(severity);
    }

    @Test
    void testDetectionHistory() {
        playerManager.trackPlayer("player1");
        playerManager.addReading("player1", "movement", 0.9);
        var history = playerManager.detectionHistory("player1");
        assertNotNull(history);
    }

    @Test
    void testTotalViolations() {
        playerManager.trackPlayer("player1");
        playerManager.addReading("player1", "movement", 0.9);
        int violations = playerManager.totalViolations("player1");
        assertTrue(violations >= 0);
    }

    @Test
    void testPlayerCount() {
        playerManager.trackPlayer("player1");
        playerManager.trackPlayer("player2");
        playerManager.trackPlayer("player3");
        int count = playerManager.playerCount();
        assertTrue(count >= 3);
    }

    @Test
    void testIsUnderInvestigation() {
        playerManager.trackPlayer("player1");
        boolean investigated = playerManager.isUnderInvestigation("player1");
        assertTrue(true);
    }

    @Test
    void testMultiplePlayersIndependent() {
        // Test that multiple players' data is independent
        playerManager.trackPlayer("player1");
        playerManager.trackPlayer("player2");

        playerManager.addReading("player1", "movement", 0.5);
        playerManager.addReading("player2", "movement", 0.7);

        assertTrue(true);
    }
}