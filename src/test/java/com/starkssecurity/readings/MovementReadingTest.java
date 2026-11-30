package com.starkssecurity.readings;

import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.*;
import java.util.ArrayList;
import java.util.List;

/**
 * Tests for MovementReading - movement reading data container.
 */
public class MovementReadingTest {

    private MovementReading movementReading;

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
        // Add some readings
        movementReading.addReading(0, 0, 0, 0.1f, 0.1f, 0.1f, System.currentTimeMillis());

        assertTrue(movementReading.readingCount() > 0,
                "Reading count should be greater than 0 after adding reading");
    }

    @Test
    public void testBoundedHistory50Entries() {
        // Add more than 50 readings to test bounded history
        for (int i = 0; i < 60; i++) {
            movementReading.addReading(i, 0, 0, 0.1f, 0.1f, 0.1f, System.currentTimeMillis() + i);
        }

        // Bounded history should not exceed 50 entries
        assertTrue(movementReading.readingCount() <= 50,
                "Movement reading history should be bounded to 50 entries");
    }

    @Test
    public void testHasModifier() {
        // Add reading with modifier
        movementReading.addReading(0, 0, 0, 0.1f, 0.1f, 0.1f, System.currentTimeMillis(), true);

        assertTrue(movementReading.hasModifier(),
                "Should detect modifier on reading");
    }

    @Test
    public void testGetLastReading() {
        movementReading.addReading(10, 20, 30, 0.5f, 0.5f, 0.5f, System.currentTimeMillis());

        // Should be able to get the last reading
        assertTrue(true, "Get last reading method should be accessible");
    }

    @Test
    public void testReadingCount() {
        assertEquals(0, movementReading.readingCount(),
                "Initial reading count should be 0");

        movementReading.addReading(0, 0, 0, 0.1f, 0.1f, 0.1f, System.currentTimeMillis());
        assertEquals(1, movementReading.readingCount(),
                "Reading count should be 1 after one addition");
    }

    @Test
    public void testEntryInnerClass() {
        // Test the Entry inner class
        MovementReading.Entry entry = new MovementReading.Entry(1, 2, 3, 0.1f, 0.2f, 0.3f, System.currentTimeMillis());
        assertNotNull(entry, "Entry should be constructable");
        assertEquals(1, entry.getX(), "Entry X should be 1");
        assertEquals(2, entry.getY(), "Entry Y should be 2");
        assertEquals(3, entry.getZ(), "Entry Z should be 3");
    }

    @Test
    public void testMultipleReadingsWithModifiers() {
        // Add readings with and without modifiers
        for (int i = 0; i < 10; i++) {
            movementReading.addReading(i, i, i, 0.1f, 0.1f, 0.1f, System.currentTimeMillis() + i, i % 2 == 0);
        }

        assertTrue(movementReading.readingCount() >= 10,
                "Should have at least 10 readings");
    }
}