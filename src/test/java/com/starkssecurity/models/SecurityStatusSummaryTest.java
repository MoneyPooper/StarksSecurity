package com.starkssecurity.models;

import org.junit.jupiter.api.*;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

class SecurityStatusSummaryTest {

    private SecurityStatusSummary summary;

    @BeforeEach
    void setUp() {
        summary = new SecurityStatusSummary();
    }

    @Test
    void testDefaultStatus() {
        // Initially should be OK
        String status = summary.getStatus();
        assertEquals("OK", status, "Default status should be OK");
    }

    @Test
    void testSetStatus() {
        summary.setStatus("INVESTIGATION");
        assertEquals("INVESTIGATION", summary.getStatus(),
                "Status should be set to INVESTIGATION");
    }

    @Test
    void testTotalViolations() {
        assertEquals(0, summary.getTotalViolations(),
                "Default total violations should be 0");

        summary.setTotalViolations(25);
        assertEquals(25, summary.getTotalViolations(),
                "Total violations should be 25 after setting");
    }

    @Test
    void testTotalChecks() {
        assertEquals(0, summary.getTotalChecks(),
                "Default total checks should be 0");

        summary.setTotalChecks(8);
        assertEquals(8, summary.getTotalChecks(),
                "Total checks should be 8 after setting");
    }

    @Test
    void testInvestigationTriggers() {
        assertEquals(0, summary.getInvestigationTriggers(),
                "Default investigation triggers should be 0");

        summary.setInvestigationTriggers(5);
        assertEquals(5, summary.getInvestigationTriggers(),
                "Investigation triggers should be 5 after setting");
    }

    @Test
    void testIsUnderInvestigation() {
        // Initially not under investigation
        assertFalse(summary.isUnderInvestigation(),
                "Should not be under investigation initially");

        summary.setInvestigationTriggers(5);
        assertTrue(summary.isUnderInvestigation(),
                "Should be under investigation after triggers exceed threshold");
    }

    @Test
    void testGetStatusDescription() {
        // Default
        String desc = summary.getStatusDescription();
        assertNotNull(desc, "Status description should not be null");

        summary.setStatus("CRITICAL");
        desc = summary.getStatusDescription();
        assertNotNull(desc, "Status description should not be null after status change");
    }

    @Test
    void testSetTotalViolations() {
        summary.setTotalViolations(100);
        assertEquals(100, summary.getTotalViolations(),
                "Total violations should be 100 after setting");
    }

    @Test
    void testSetTotalChecks() {
        summary.setTotalChecks(15);
        assertEquals(15, summary.getTotalChecks(),
                "Total checks should be 15 after setting");
    }

    @Test
    void testSetInvestigationTriggers() {
        summary.setInvestigationTriggers(10);
        assertEquals(10, summary.getInvestigationTriggers(),
                "Investigation triggers should be 10 after setting");
    }

    @Test
    void testToString() {
        String str = summary.toString();
        assertNotNull(str, "toString should not return null");
        assertTrue(str.length() > 0, "toString should return non-empty string");
        assertTrue(str.contains("status"), "toString should contain status");
        assertTrue(str.contains("violations"), "toString should contain violations");
    }

    @Test
    void testConstructorWithValues() {
        SecurityStatusSummary customSummary = new SecurityStatusSummary(
                "INVESTIGATION", 25, 8, 5);
        assertEquals("INVESTIGATION", customSummary.getStatus());
        assertEquals(25, customSummary.getTotalViolations());
        assertEquals(8, customSummary.getTotalChecks());
        assertEquals(5, customSummary.getInvestigationTriggers());
    }
}