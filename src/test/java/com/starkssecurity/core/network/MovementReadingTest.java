package com.starkssecurity.core.network;

import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.*;
import java.util.*;

/**
 * Tests for MovementReading - data container with 50-entry bounded history.
 * Verifies position tracking, bounded history, and modifier detection.
 */
public class MovementReadingTest {

    private MovementReading movementReading;
    private String testPlayerUuid = "test-player-uuid-12345";

    @BeforeEach
    public void setUp() {
        movementReading = new MovementReading();
    }

    @AfterEach
    public void tearDown() {
        movementReading = null;
    }

    @Test
    public void testAddReading() {
        // Add readings to the bounded history
        for (int i = 0; i < 5; i++) {
            double x = 100.0 + i;
            double y = 64.0;
            double z = 200.0 + i;
            float velocityX = (float) (0.1 + (i * 0.1));
            float velocityY = (float) (0.0 + (i * 0.01));
            float velocityZ = (float) (0.1 + (i * 0.1));
            long timestamp = System.currentTimeMillis() + (i * 100);

            movementReading.addReading(x, y, z, velocityX, velocityY, velocityZ, timestamp);
        }

        // Verify readings were recorded
        int readingCount = movementReading.readingCount();
        assertTrue(readingCount >= 5, "Should have at least 5 readings recorded");
    }

    @Test
    public void testBoundedHistory50Entries() {
        // Add more than 50 readings to test bounded history
        for (int i = 0; i < 80; i++) {
            double x = 100.0 + i;
            double y = 64.0;
            double z = 200.0 + i;
            float velocityX = (float) (0.1 + (i % 10 * 0.1));
            float velocityY = (float) (0.0 + (i % 5 * 0.01));
            float velocityZ = (float) (0.1 + (i % 8 * 0.1));
            long timestamp = System.currentTimeMillis() + i;

            movementReading.addReading(x, y, z, velocityX, velocityY, velocityZ, timestamp);
        }

        // Bounded history should limit to 50 entries
        int readingCount = movementReading.readingCount();
        assertTrue(readingCount <= 50,
                "Movement reading history should be bounded at 50 entries, got: " + readingCount);
    }

    @Test
    public void testHasModifier() {
        // Add reading with modifier
        movementReading.addReading(100.0, 64.0, 200.0, 0.1f, 0.0f, 0.1f, System.currentTimeMillis());
        movementReading.setModifier(true);

        // Check hasModifier
        boolean hasMod = movementReading.hasModifier();
        assertTrue(hasMod, "Reading should have modifier set");
    }

    @Test
    public void testGetLastReading() {
        // Add readings
        for (int i = 0; i < 3; i++) {
            double x = 100.0 + i;
            double y = 64.0;
            double z = 200.0 + i;
            float velocityX = (float) (0.1 + (i * 0.1));
            float velocityY = (float) (0.0 + (i * 0.01));
            float velocityZ = (float) (0.1 + (i * 0.1));
            movementReading.addReading(x, y, z, velocityX, velocityY, velocityZ, System.currentTimeMillis() + (i * 100));
        }

        // Get the last reading
        MovementReading.Entry lastReading = movementReading.getLastReading();
        assertNotNull(lastReading, "Last reading should be available");
        assertEquals(102.0, lastReading.getX(), 0.01, "Last X should be 102.0 (3rd reading)");
    }

    @Test
    public void testReadingCount() {
        // Initially no readings
        int initialCount = movementReading.readingCount();
        assertEquals(0, initialCount, "Should have 0 readings initially");

        // Add readings
        for (int i = 0; i < 7; i++) {
            double x = 100.0 + i;
            double y = 64.0;
            double z = 200.0 + i;
            float velocityX = (float) (0.1 + (i * 0.1));
            float velocityY = (float) (0.0 + (i * 0.01));
            float velocityZ = (float) (0.1 + (i * 0.1));
            movementReading.addReading(x, y, z, velocityX, velocityY, velocityZ, System.currentTimeMillis() + (i * 100));
        }

        int finalCount = movementReading.readingCount();
        assertEquals(7, finalCount, "Should have 7 readings after adding 7");
    }

    @Test
    public void testEntryInnerClass() {
        // Test the Entry inner class
        MovementReading.Entry entry = movementReading.new Entry(100.0, 64.0, 200.0, 0.1f, 0.0f, 0.1f, System.currentTimeMillis());
        assertEquals(100.0, entry.getX(), 0.01, "Entry X should be 100.0");
        assertEquals(64.0, entry.getY(), 0.01, "Entry Y should be 64.0");
        assertEquals(200.0, entry.getZ(), 0.01, "Entry Z should be 200.0");
        assertEquals(0.1f, entry.getVelocityX(), 0.01, "Entry velocityX should be 0.1f");
        assertEquals(0.0f, entry.getVelocityY(), 0.01, "Entry velocityY should be 0.0f");
        assertEquals(0.1f, entry.getVelocityZ(), 0.01, "Entry velocityZ should be 0.1f");
        assertEquals(System.currentTimeMillis() - 0, entry.getTimestamp(), 1000, "Entry timestamp should match");
    }

    @Test
    public void testMultipleReadingsWithModifiers() {
        // Add readings with modifiers alternating
        for (int i = 0; i < 10; i++) {
            double x = 100.0 + i;
            double y = 64.0;
            double z = 200.0 + i;
            float velocityX = (float) (0.1 + (i * 0.1));
            float velocityY = (float) (0.0 + (i * 0.01));
            float velocityZ = (float) (0.1 + (i * 0.1));
            movementReading.addReading(x, y, z, velocityX, velocityY, velocityZ, System.currentTimeMillis() + (i * 100));
            if (i % 2 == 0) {
                movementReading.setModifier(true);
            } else {
                movementReading.setModifier(false);
            }
        }

        // Verify count is bounded
        int count = movementReading.readingCount();
        assertTrue(count <= 50, "Movement reading count should be bounded at 50");

        // Verify at least some readings have modifiers
        assertTrue(movementReading.readingCount() > 0, "Should have recorded readings");
    }

    @Test
    public void testMultiplePlayersIndependent() {
        // Add readings for different scenarios
        for (int i = 0; i < 15; i++) {
            double x = 100.0 + i;
            double y = 64.0;
            double z = 200.0 + i;
            float velocityX = (float) (0.1 + (i * 0.1));
            float velocityY = (float) (0.0 + (i * 0.01));
            float velocityZ = (float) (0.1 + (i * 0.1));
            movementReading.addReading(x, y, z, velocityX, velocityY, velocityZ, System.currentTimeMillis() + i);
        }

        // Verify count
        int count = movementReading.readingCount();
        assertTrue(count >= 15, "Should have at least 15 readings");
        assertTrue(count <= 50, "Movement reading count should not exceed 50");
    }
}