package com.starkssecurity;

import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.*;
import org.bukkit.command.Command;
import org.bukkit.command.CommandSender;

/**
 * Tests for SecurityCommandCompleter - tab completer for /starkssecurity.
 */
public class SecurityCommandCompleterTest {

    private SecurityCommandCompleter commandCompleter;

    @BeforeEach
    public void setUp() {
        commandCompleter = new SecurityCommandCompleter();
    }

    @AfterEach
    public void tearDown() {
        commandCompleter = null;
    }

    @Test
    public void testPluginInitialization() {
        assertNotNull(commandCompleter.getPlugin(), "Command completer should have a plugin reference");
    }

    @Test
    public void testTabCompleteHelp() {
        // Test tab completion for help sub-command
        assertDoesNotThrow(() -> commandCompleter.onTabComplete(
                new Command("test", ""), null, 0, new String[]{"/starkssecurity", "help"}),
                "Tab complete for help should not throw exception");
    }

    @Test
    public void testTabCompleteReload() {
        // Test tab completion for reload sub-command
        assertDoesNotThrow(() -> commandCompleter.onTabComplete(
                new Command("test", ""), null, 0, new String[]{"/starkssecurity", "reload"}),
                "Tab complete for reload should not throw exception");
    }

    @Test
    public void testTabCompleteStatus() {
        // Test tab completion for status sub-command
        assertDoesNotThrow(() -> commandCompleter.onTabComplete(
                new Command("test", ""), null, 0, new String[]{"/starkssecurity", "status"}),
                "Tab complete for status should not throw exception");
    }

    @Test
    public void testTabCompleteVersion() {
        // Test tab completion for version sub-command
        assertDoesNotThrow(() -> commandCompleter.onTabComplete(
                new Command("test", ""), null, 0, new String[]{"/starkssecurity", "version"}),
                "Tab complete for version should not throw exception");
    }

    @Test
    public void testTabCompleteInfo() {
        // Test tab completion for info sub-command
        assertDoesNotThrow(() -> commandCompleter.onTabComplete(
                new Command("test", ""), null, 0, new String[]{"/starkssecurity", "info"}),
                "Tab complete for info should not throw exception");
    }

    @Test
    public void testTabCompleteInspect() {
        // Test tab completion for inspect sub-command
        assertDoesNotThrow(() -> commandCompleter.onTabComplete(
                new Command("test", ""), null, 0, new String[]{"/starkssecurity", "inspect"}),
                "Tab complete for inspect should not throw exception");
    }

    @Test
    public void testTabCompleteAlerts() {
        // Test tab completion for alerts sub-command
        assertDoesNotThrow(() -> commandCompleter.onTabComplete(
                new Command("test", ""), null, 0, new String[]{"/starkssecurity", "alerts"}),
                "Tab complete for alerts should not throw exception");
    }

    @Test
    public void testTabCompleteDebug() {
        // Test tab completion for debug sub-command
        assertDoesNotThrow(() -> commandCompleter.onTabComplete(
                new Command("test", ""), null, 0, new String[]{"/starkssecurity", "debug"}),
                "Tab complete for debug should not throw exception");
    }

    @Test
    public void testTabCompleteChecks() {
        // Test tab completion for checks sub-command
        assertDoesNotThrow(() -> commandCompleter.onTabComplete(
                new Command("test", ""), null, 0, new String[]{"/starkssecurity", "checks"}),
                "Tab complete for checks should not throw exception");
    }

    @Test
    public void testTabCompleteViolations() {
        // Test tab completion for violations sub-command
        assertDoesNotThrow(() -> commandCompleter.onTabComplete(
                new Command("test", ""), null, 0, new String[]{"/starkssecurity", "violations"}),
                "Tab complete for violations should not throw exception");
    }

    @Test
    public void testTabCompleteHistory() {
        // Test tab completion for history sub-command
        assertDoesNotThrow(() -> commandCompleter.onTabComplete(
                new Command("test", ""), null, 0, new String[]{"/starkssecurity", "history"}),
                "Tab complete for history should not throw exception");
    }

    @Test
    public void testTabCompleteExemptions() {
        // Test tab completion for exemptions sub-command
        assertDoesNotThrow(() -> commandCompleter.onTabComplete(
                new Command("test", ""), null, 0, new String[]{"/starkssecurity", "exemptions"}),
                "Tab complete for exemptions should not throw exception");
    }

    @Test
    public void testTabCompletePerformance() {
        // Test tab completion for performance sub-command
        assertDoesNotThrow(() -> commandCompleter.onTabComplete(
                new Command("test", ""), null, 0, new String[]{"/starkssecurity", "performance"}),
                "Tab complete for performance should not throw exception");
    }

    @Test
    public void testTabCompleteDiagnostics() {
        // Test tab completion for diagnostics sub-command
        assertDoesNotThrow(() -> commandCompleter.onTabComplete(
                new Command("test", ""), null, 0, new String[]{"/starkssecurity", "diagnostics"}),
                "Tab complete for diagnostics should not throw exception");
    }

    @Test
    public void testTabCompleteModules() {
        // Test tab completion for modules sub-command
        assertDoesNotThrow(() -> commandCompleter.onTabComplete(
                new Command("test", ""), null, 0, new String[]{"/starkssecurity", "modules"}),
                "Tab complete for modules should not throw exception");
    }

    @Test
    public void testTabCompleteConfig() {
        // Test tab completion for config sub-command
        assertDoesNotThrow(() -> commandCompleter.onTabComplete(
                new Command("test", ""), null, 0, new String[]{"/starkssecurity", "config"}),
                "Tab complete for config should not throw exception");
    }

    @Test
    public void testTabCompleteReport() {
        // Test tab completion for report sub-command
        assertDoesNotThrow(() -> commandCompleter.onTabComplete(
                new Command("test", ""), null, 0, new String[]{"/starkssecurity", "report"}),
                "Tab complete for report should not throw exception");
    }

    @Test
    public void testTabCompleteStorage() {
        // Test tab completion for storage sub-command
        assertDoesNotThrow(() -> commandCompleter.onTabComplete(
                new Command("test", ""), null, 0, new String[]{"/starkssecurity", "storage"}),
                "Tab complete for storage should not throw exception");
    }

    @Test
    public void testTabCompletePlayerCompletion() {
        // Test tab completion with player name
        assertDoesNotThrow(() -> commandCompleter.onTabComplete(
                new Command("test", ""), null, 0, new String[]{"/starkssecurity", "checks", "Player1"}),
                "Tab complete with player name should not throw exception");
    }

    @Test
    public void testTabCompleteCheckIdCompletion() {
        // Test tab completion with check ID
        assertDoesNotThrow(() -> commandCompleter.onTabComplete(
                new Command("test", ""), null, 0, new String[]{"/starkssecurity", "violations", "movement"}),
                "Tab complete with check ID should not throw exception");
    }

    @Test
    public void testTabCompleteStorageFileCompletion() {
        // Test tab completion with storage file path
        assertDoesNotThrow(() -> commandCompleter.onTabComplete(
                new Command("test", ""), null, 0, new String[]{"/starkssecurity", "storage", "config"}),
                "Tab complete with storage file should not throw exception");
    }
}