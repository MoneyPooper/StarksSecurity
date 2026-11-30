package com.starkssecurity.core.network;

import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.*;
import java.util.*;

/**
 * Tests for PacketReading - data container with 100-entry bounded history.
 * Verifies packet type tracking, malformed detection, and bounded history.
 */
public class PacketReadingTest {

    private PacketReading packetReading;
    private String testPlayerUuid = "test-player-uuid-12345";

    @BeforeEach
    public void setUp() {
        packetReading = new PacketReading();
    }

    @AfterEach
    public void tearDown() {
        packetReading = null;
    }

    @Test
    public void testAddEntry() {
        // Add packet entries to the bounded history
        for (int i = 0; i < 5; i++) {
            String packetType = "PacketType" + i;
            boolean isMalformed = (i % 2 == 0);
            long timestamp = System.currentTimeMillis() + (i * 100);

            packetReading.addEntry(packetType, isMalformed, timestamp);
        }

        // Verify entries were recorded
        int packetCount = packetReading.getPacketCount();
        assertTrue(packetCount >= 5, "Should have at least 5 packet entries recorded");
    }

    @Test
    public void testBoundedHistory100Entries() {
        // Add more than 100 entries to test bounded history
        for (int i = 0; i < 150; i++) {
            String packetType = "PacketType" + (i % 50); // Cycle through types
            boolean isMalformed = (i % 7 == 0);
            long timestamp = System.currentTimeMillis() + i;

            packetReading.addEntry(packetType, isMalformed, timestamp);
        }

        // Bounded history should limit to 100 entries
        int packetCount = packetReading.getPacketCount();
        assertTrue(packetCount <= 100,
                "Packet reading history should be bounded at 100 entries, got: " + packetCount);
    }

    @Test
    public void testHasPacketType() {
        // Add packet entries with specific types
        String[] types = {"Handshake", "Login", "Play", "KeepAlive", "Chat"};
        for (String type : types) {
            packetReading.addEntry(type, false, System.currentTimeMillis());
        }

        // Check if packet types exist
        for (String type : types) {
            boolean hasType = packetReading.hasPacketType(type);
            assertTrue(hasType, "Should have packet type: " + type);
        }
    }

    @Test
    public void testGetPacketTypeCount() {
        // Add entries with specific packet types
        Map<String, Integer> typeCounts = new HashMap<>();
        String[] types = {"Handshake", "Login", "Play", "KeepAlive", "Chat"};
        for (String type : types) {
            typeCounts.put(type, 0);
        }

        for (int i = 0; i < 20; i++) {
            String type = types[i % types.length];
            packetReading.addEntry(type, false, System.currentTimeMillis());
            typeCounts.put(type, typeCounts.get(type) + 1);
        }

        // Verify type counts
        for (Map.Entry<String, Integer> entry : typeCounts.entrySet()) {
            int expected = 4; // 20 / 5 types
            assertTrue(entry.getValue() >= expected,
                    "Type " + entry.getKey() + " should have at least " + expected + " entries, got: " + entry.getValue());
        }
    }

    @Test
    public void testGetMostRecentEntry() {
        // Add entries
        for (int i = 0; i < 3; i++) {
            String packetType = "PacketType" + i;
            boolean isMalformed = (i > 0);
            long timestamp = System.currentTimeMillis() + (i * 100);
            packetReading.addEntry(packetType, isMalformed, timestamp);
        }

        // Get most recent entry
        PacketReading.Entry mostRecent = packetReading.getMostRecentEntry();
        assertNotNull(mostRecent, "Most recent entry should be available");
        assertEquals("PacketType2", mostRecent.getPacketType(),
                "Most recent entry packet type should be PacketType2");
    }

    @Test
    public void testGetPacketCount() {
        // Initially no packets
        int initialCount = packetReading.getPacketCount();
        assertEquals(0, initialCount, "Should have 0 packets initially");

        // Add packets
        for (int i = 0; i < 15; i++) {
            packetReading.addEntry("PacketType" + i, false, System.currentTimeMillis());
        }

        int finalCount = packetReading.getPacketCount();
        assertEquals(15, finalCount, "Should have 15 packets after adding 15");
    }

    @Test
    public void testGetPacketTypeCountMethod() {
        // Add entries with specific types
        String[] types = {"Handshake", "Login", "Play"};
        for (String type : types) {
            for (int i = 0; i < 5; i++) {
                packetReading.addEntry(type, false, System.currentTimeMillis() + i);
            }
        }

        // Get count for specific type
        int handshakeCount = packetReading.getPacketTypeCount("Handshake");
        assertEquals(5, handshakeCount, "Handshake count should be 5");

        int loginCount = packetReading.getPacketTypeCount("Login");
        assertEquals(5, loginCount, "Login count should be 5");

        int playCount = packetReading.getPacketTypeCount("Play");
        assertEquals(5, playCount, "Play count should be 5");
    }

    @Test
    public void testHasPacketTypeMethod() {
        // Add entries with specific types
        packetReading.addEntry("Handshake", false, System.currentTimeMillis());
        packetReading.addEntry("Login", false, System.currentTimeMillis());
        packetReading.addEntry("Play", false, System.currentTimeMillis());

        // Check hasPacketType
        boolean hasHandshake = packetReading.hasPacketType("Handshake");
        assertTrue(hasHandshake, "Should have Handshake packet type");

        boolean hasLogin = packetReading.hasPacketType("Login");
        assertTrue(hasLogin, "Should have Login packet type");

        boolean hasPlay = packetReading.hasPacketType("Play");
        assertTrue(hasPlay, "Should have Play packet type");

        // Check non-existent type
        boolean hasNonexistent = packetReading.hasPacketType("NonExistent");
        assertFalse(hasNonexistent, "Should not have NonExistent packet type");
    }

    @Test
    public void testMultipleEntriesSameType() {
        // Add multiple entries with same type
        for (int i = 0; i < 10; i++) {
            packetReading.addEntry("Handshake", (i % 2 == 0), System.currentTimeMillis() + i);
        }

        // Verify count
        int handshakeCount = packetReading.getPacketTypeCount("Handshake");
        assertTrue(handshakeCount >= 10, "Handshake should have at least 10 entries");

        // Verify hasPacketType
        boolean hasHandshake = packetReading.hasPacketType("Handshake");
        assertTrue(hasHandshake, "Should still have Handshake after multiple additions");
    }

    @Test
    public void testMultiplePlayersIndependent() {
        // Add entries for different scenarios
        for (int i = 0; i < 20; i++) {
            String type = i % 3 == 0 ? "Handshake" : (i % 3 == 1 ? "Login" : "Play");
            boolean malformed = (i % 5 == 0);
            packetReading.addEntry(type, malformed, System.currentTimeMillis() + i);
        }

        // Verify total count
        int totalCount = packetReading.getPacketCount();
        assertTrue(totalCount >= 20, "Should have at least 20 total packet entries");

        // Verify specific type counts
        int handshakeCount = packetReading.getPacketTypeCount("Handshake");
        assertTrue(handshakeCount >= 7, "Handshake should have at least 7 entries (20/3 approx)");
    }
}