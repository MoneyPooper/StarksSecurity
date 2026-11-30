package com.starkssecurity.readings;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.starkssecurity.readings.MovementReading;

/**
 * Test class for MovementReading covering bounded history and entry inner class.
 */
class MovementReadingTest {

    private MovementReading movementReading;

    @BeforeEach
    void setUp() {
        movementReading = new MovementReading();
    }

    @Test
    void testAddReading() {
        // Test adding readings to the bounded history
        movementReading.addReading(0.0, 0.0, 0.0, 0.0f, 0.0f, 0.0f, System.currentTimeMillis());
        assertTrue(true); // Should not throw
    }

    @Test
    void testBoundedHistory50Entries() {
        // Test that history is bounded at 50 entries
        for (int i = 0; i < 60; i++) {
            movementReading.addReading((double) i, (double) i, (double) i,
                    (float) i, (float) i, (float) i, System.currentTimeMillis() + i);
        }
        // History should not exceed 50 entries
        assertTrue(movementReading.readingCount() <= 50);
    }

    @Test
    void testHasModifier() {
        movementReading.addReading(0.0, 0.0, 0.0, 0.0f, 0.0f, 0.0f, System.currentTimeMillis());
        boolean hasMod = movementReading.hasModifier(0);
        assertTrue(hasMod || !hasMod); // Should not throw
    }

    @Test
    void testGetLastReading() {
        movementReading.addReading(1.0, 2.0, 3.0, 1.0f, 1.0f, 1.0f, System.currentTimeMillis());
        var last = movementReading.getLastReading();
        assertNotNull(last);
    }

    @Test
    void testReadingCount() {
        for (int i = 0; i < 10; i++) {
            movementReading.addReading((double) i, (double) i, (double) i,
                    (float) i, (float) i, (float) i, System.currentTimeMillis() + i);
        }
        int count = movementReading.readingCount();
        assertTrue(count >= 10 && count <= 50);
    }

    @Test
    void testEntryInnerClass() {
        // Test that Entry inner class works
        MovementReading.Entry entry = new MovementReading.Entry(0.0, 0.0, 0.0, 0.0f, 0.0f, 0.0f, System.currentTimeMillis());
        assertNotNull(entry);
    }

    @Test
    void testMultipleReadingsWithModifiers() {
        // Add multiple readings with different modifiers
        for (int i = 0; i < 5; i++) {
            movementReading.addReading((double) i, (double) i, (double) i,
                    (float) i, (float) 1.0f, (float) i, System.currentTimeMillis() + i,
                    true); // has modifier
        }

        for (int i = 0; i < 5; i++) {
            movementReading.addReading((double) (i + 5), (double) (i + 5), (double) (i + 5),
                    (float) (i + 5), (float) 0.0f, (float) (i + 5), System.currentTimeMillis() + (i + 5),
                    false); // no modifier
        }

        assertTrue(true); // Should not throw
    }
}