package com.starkssecurity;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * Test class for SecurityStatusSummary covering standardized status summary model.
 */
class SecurityStatusSummaryTest {

    private SecurityStatusSummary summary;

    @BeforeEach
    void setUp() {
        summary = new SecurityStatusSummary("investigation", 15, 8);
    }

    @Test
    void testStatus() {
        assertEquals("investigation", summary.getStatus());
    }

    @Test
    void testTotalViolations() {
        assertEquals(15, summary.getTotalViolations());
    }

    @Test
    void testTotalChecks() {
        assertEquals(8, summary.getTotalChecks());
    }

    @Test
    void testInvestigationTriggers() {
        assertTrue(summary.isUnderInvestigation());
    }

    @Test
    void testGetStatusDescription() {
        String desc = summary.getStatusDescription();
        assertNotNull(desc);
        assertTrue(desc.length() > 0);
    }

    @Test
    void testToString() {
        String str = summary.toString();
        assertNotNull(str);
        assertTrue(str.length() > 0);
    }

    @Test
    void testEquals() {
        SecurityStatusSummary same = new SecurityStatusSummary("investigation", 15, 8);
        assertEquals(summary, same);
    }

    @Test
    void testHashCode() {
        SecurityStatusSummary same = new SecurityStatusSummary("investigation", 15, 8);
        assertEquals(summary.hashCode(), same.hashCode());
    }

    @Test
    void testCreateWithInvestigation() {
        SecurityStatusSummary inv = SecurityStatusSummary.createWithInvestigation(20, 10);
        assertEquals("investigation", inv.getStatus());
        assertTrue(inv.isUnderInvestigation());
    }

    @Test
    void testCreateWithDifferentViolations() {
        SecurityStatusSummary summary2 = SecurityStatusSummary.createWithDifferentViolations(5, 3);
        assertEquals(5, summary2.getTotalViolations());
        assertEquals(3, summary2.getTotalChecks());
    }
}