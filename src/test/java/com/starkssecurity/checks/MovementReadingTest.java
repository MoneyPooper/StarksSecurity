package com.starkssecurity.checks;

import com.starkssecurity.models.CheckConfiguration;
import com.starkssecurity.models.DetectionResult;
import org.junit.jupiter.api.*;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

class MovementReadingTest {

    private MovementEvent movementEvent;

    @BeforeEach
    void setUp() {
        movementEvent = new MovementEvent();
    }

    @Test
    void testAddReading() {
        MovementEvent.MovementReading reading = movementEvent.new Reading();
        movementEvent.addReading(reading);
        assertEquals(1, movementEvent.readingCount());
    }

    @Test
    void testBoundedHistory50Entries() {
        // Add more than 50 readings to test bounded history
        for (int i = 0; i < 60; i++) {
            MovementEvent.MovementReading reading = movementEvent.new Reading();
            movementEvent.addReading(reading);
        }
        // History should be bounded at 50 entries
        assertTrue(movementEvent.readingCount() <= 50,
                "History should be bounded at 50 entries, got: " + movementEvent.readingCount());
    }

    @Test
    void testHasModifier() {
        MovementEvent.MovementReading reading = movementEvent.new Reading();
        reading.addModifier("is_flying");
        movementEvent.setReading(reading);
        assertTrue(movementEvent.hasModifier("is_flying"),
                "Should have is_flying modifier");
    }

    @Test
    void testGetLastReading() {
        MovementEvent.MovementReading reading = movementEvent.new Reading();
        reading.setX(10.0);
        reading.setY(64.0);
        reading.setZ(200.0);
        movementEvent.addReading(reading);

        MovementEvent.MovementReading last = movementEvent.getLastReading();
        assertNotNull(last, "Last reading should not be null");
        assertEquals(10.0, last.getX(), 0.001, "X coordinate should be 10.0");
        assertEquals(64.0, last.getY(), 0.001, "Y coordinate should be 64.0");
        assertEquals(200.0, last.getZ(), 0.001, "Z coordinate should be 200.0");
    }

    @Test
    void testReadingCount() {
        assertEquals(0, movementEvent.readingCount(), "New event should have 0 readings");

        MovementEvent.MovementReading reading1 = movementEvent.new Reading();
        movementEvent.addReading(reading1);
        assertEquals(1, movementEvent.readingCount(), "Should have 1 reading after add");

        MovementEvent.MovementReading reading2 = movementEvent.new Reading();
        movementEvent.addReading(reading2);
        assertEquals(2, movementEvent.readingCount(), "Should have 2 readings after second add");
    }

    @Test
    void testEntryInnerClass() {
        MovementEvent.MovementReading reading = movementEvent.new Reading();
        assertNotNull(reading, "Entry inner class should be accessible");
        assertTrue(reading instanceof MovementEvent.MovementReading,
                "Should be MovementReading instance");
    }

    @Test
    void testMultipleReadingsWithModifiers() {
        // Add multiple readings with different modifiers
        for (int i = 0; i < 5; i++) {
            MovementEvent.MovementReading reading = movementEvent.new Reading();
            reading.addModifier("modifier_" + i);
            movementEvent.addReading(reading);
        }

        assertEquals(5, movementEvent.readingCount(), "Should have 5 readings");
        assertTrue(movementEvent.hasModifier("modifier_0"),
                "Should have modifier_0");
        assertTrue(movementEvent.hasModifier("modifier_4"),
                "Should have modifier_4");
    }
}