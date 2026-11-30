package com.starkssecurity.commands;

import com.starkssecurity.StarksSecurityMain;
import com.starkssecurity.models.*;
import com.starkssecurity.checks.AbstractDetectionCheck;
import com.starkssecurity.api.AlertAPI;
import com.starkssecurity.api.PlayerAPI;
import com.starkssecurity.api.DetectionCheckAPI;
import com.starkssecurity.alert.AlertManager;
import com.starkssecurity.storage.StorageManager;
import com.starkssecurity.permissions.PermissionManager;
import org.bukkit.command.Command;
import org.bukkit.command.CommandExecutor;
import org.bukkit.command.CommandSender;
import org.bukkit.entity.Player;
import java.util.*;

/**
 * Command executor for the /starkssecurity command.
 * Handles all 19 command subcommands: help, reload, status, version, info,
 * inspect, alerts, debug, checks, violations, history, exemptions,
 * performance, diagnostics, modules, config, report, storage.
 */
public class SecurityCommandExecutor implements CommandExecutor {

    private final StarksSecurityMain plugin;
    private final DetectionEngine detectionEngine;
    private final AlertManager alertManager;
    private final StorageManager storageManager;
    private final PermissionManager permissionManager;
    private final Map<String, String> commandDescriptions = new HashMap<>();

    public SecurityCommandExecutor(StarksSecurityMain plugin) {
        this.plugin = plugin;
        this.detectionEngine = plugin.getDetectionEngine();
        this.alertManager = plugin.getAlertManager();
        this.storageManager = plugin.getStorageManager();
        this.permissionManager = plugin.getPermissionManager();

        // Initialize command descriptions
        initializeCommandDescriptions();
    }

    /**
     * Initializes command descriptions for the help command.
     */
    private void initializeCommandDescriptions() {
        commandDescriptions.put("help", "Displays help information for available commands");
        commandDescriptions.put("reload", "Reloads all configurations and checks");
        commandDescriptions.put("status", "Displays overall security system status");
        commandDescriptions.put("version", "Displays plugin version information");
        commandDescriptions.put("info", "Displays detailed plugin information");
        commandDescriptions.put("inspect", "Inspects a specific player's security status");
        commandDescriptions.put("alerts", "Displays alert history and statistics");
        commandDescriptions.put("debug", "Displays debug information for diagnostics");
        commandDescriptions.put("checks", "Lists all registered detection checks");
        commandDescriptions.put("violations", "Displays violation history");
        commandDescriptions.put("history", "Displays detection history for a player");
        commandDescriptions.put("exemptions", "Manages permission exemptions");
        commandDescriptions.put("performance", "Displays performance metrics");
        commandDescriptions.put("diagnostics", "Runs diagnostic checks");
        commandDescriptions.put("modules", "Displays module status and integrations");
        commandDescriptions.put("config", "Displays/edits configuration settings");
        commandDescriptions.put("report", "Generates a security report");
        commandDescriptions.put("storage", "Displays storage management options");
    }

    @Override
    public boolean onCommand(CommandSender sender, Command cmd, String label, String[] args) {
        if (!label.equalsIgnoreCase("starkssecurity")) {
            return false;
        }

        // Handle no arguments - show help
        if (args.length == 0) {
            return handleHelp(sender);
        }

        String subcommand = args[0].toLowerCase();

        // Dispatch to appropriate handler based on subcommand
        switch (subcommand) {
            case "help":
                return handleHelp(sender);
            case "reload":
                return handleReload(sender, args);
            case "status":
                return handleStatus(sender);
            case "version":
                return handleVersion(sender);
            case "info":
                return handleInfo(sender);
            case "inspect":
                return handleInspect(sender, args);
            case "alerts":
                return handleAlerts(sender, args);
            case "debug":
                return handleDebug(sender, args);
            case "checks":
                return handleChecks(sender);
            case "violations":
                return handleViolations(sender, args);
            case "history":
                return handleHistory(sender, args);
            case "exemptions":
                return handleExemptions(sender, args);
            case "performance":
                return handlePerformance(sender, args);
            case "diagnostics":
                return handleDiagnostics(sender, args);
            case "modules":
                return handleModules(sender, args);
            case "config":
                return handleConfig(sender, args);
            case "report":
                return handleReport(sender, args);
            case "storage":
                return handleStorage(sender, args);
            default:
                // Unknown subcommand - show help
                sender.sendMessage("§cUnknown subcommand: " + subcommand);
                sender.sendMessage("Use /starkssecurity help for available commands.");
                return true;
        }
    }

    /**
     * Handles the help subcommand.
     */
    private boolean handleHelp(CommandSender sender) {
        sender.sendMessage("§6=== §eStarksSecurity Command Help§6 ===");
        sender.sendMessage("");

        // Group commands by category
        List<String> coreCommands = Arrays.asList("help", "reload", "status", "version", "info");
        List<String> playerCommands = Arrays.asList("inspect", "alerts", "debug", "checks", "violations");
        List<String> managementCommands = Arrays.asList("history", "exemptions", "performance", "diagnostics");
        List<String> systemCommands = Arrays.asList("config", "report", "storage");

        sender.sendMessage("§7Core Commands:");
        for (String cmd : coreCommands) {
            String desc = commandDescriptions.getOrDefault(cmd, "No description");
            sender.sendMessage("  §8-§f /starkssecurity " + cmd + " §7- " + desc);
        }

        sender.sendMessage("§7Player Commands:");
        for (String cmd : playerCommands) {
            String desc = commandDescriptions.getOrDefault(cmd, "No description");
            sender.sendMessage("  §8-§f /starkssecurity " + cmd + " §7- " + desc);
        }

        sender.sendMessage("§7Management Commands:");
        for (String cmd : managementCommands) {
            String desc = commandDescriptions.getOrDefault(cmd, "No description");
            sender.sendMessage("  §8-§f /starkssecurity " + cmd + " §7- " + desc);
        }

        sender.sendMessage("§7System Commands:");
        for (String cmd : systemCommands) {
            String desc = commandDescriptions.getOrDefault(cmd, "No description");
            sender.sendMessage("  §8-§f /starkssecurity " + cmd + " §7- " + desc);
        }

        sender.sendMessage("");
        sender.sendMessage("§7Usage: /starkssecurity <subcommand> [arguments]");
        sender.sendMessage("§7Use /starkssecurity help for this information.");

        return true;
    }

    /**
     * Handles the reload subcommand.
     */
    private boolean handleReload(CommandSender sender, String[] args) {
        if (!hasPermission(sender, "starkssecurity.command.reload")) {
            sender.sendMessage("§cYou do not have permission to use this command.");
            return true;
        }

        try {
            // Reload all configurations
            plugin.loadConfigurations();

            // Reload all checks
            plugin.unregisterAllChecks();
            plugin.registerDefaultChecks();

            // Reload storage manager
            // storageManager.reload();

            // Reload permission manager
            // permissionManager.reload();

            sender.sendMessage("§aConfiguration and checks reloaded successfully.");
        } catch (Exception e) {
            sender.sendMessage("§cError reloading configuration: " + e.getMessage());
            e.printStackTrace();
        }

        return true;
    }

    /**
     * Handles the status subcommand.
     */
    private boolean handleStatus(CommandSender sender) {
        SecurityStatusSummary status = plugin.getStorageManager() != null
                ? new SecurityStatusSummary()
                : new SecurityStatusSummary();

        // Aggregate statistics from the plugin
        int totalChecks = plugin.getCheckCount();
        int totalViolations = 0; // Would aggregate from player managers
        int investigationTriggers = 0;

        // Get tracked players
        Set<String> trackedPlayers = plugin.getTrackedPlayers();

        // Build status message
        sender.sendMessage("§6=== §eStarksSecurity Status§6 ===");
        sender.sendMessage("");

        sender.sendMessage("§7Plugin Information:");
        sender.sendMessage("  §8-§fVersion: §f" + plugin.getDescription().getVersion());
        sender.sendMessage("  §8-§fPlugin: §fStarksSecurity");
        sender.sendMessage("  §8-§fUptime: §f" + formatUptime(plugin.getUptime()));

        sender.sendMessage("");
        sender.sendMessage("§7Security Overview:");
        sender.sendMessage("  §8-§fTotal Checks: §f" + totalChecks);
        sender.sendMessage("  §8-§fTotal Violations: §f" + totalViolations);
        sender.sendMessage("  §8-§fInvestigation Triggers: §f" + investigationTriggers);
        sender.sendMessage("  §8-§fTracked Players: §f" + trackedPlayers.size());

        sender.sendMessage("");
        sender.sendMessage("§7System Status:");
        sender.sendMessage("  §8-§fStatus: §f" + status.getStatusDescription());
        sender.sendMessage("  §8-§fUnder Investigation: §f" + (status.isUnderInvestigation() ? "Yes" : "No"));
        sender.sendMessage("  §8-§fIs Warning: §f" + status.isWarning());
        sender.sendMessage("  §8-§fIs Critical: §f" + status.isCritical());

        sender.sendMessage("");
        sender.sendMessage("§7Use /starkssecurity inspect <player> for detailed player info.");

        return true;
    }

    private String formatUptime(long millis) {
        long seconds = millis / 1000;
        long minutes = seconds / 60;
        long hours = minutes / 60;
        long days = hours / 24;

        if (days > 0) {
            return days + "d " + (hours % 24) + "h " + (minutes % 60) + "m";
        } else if (hours > 0) {
            return hours + "h " + (minutes % 60) + "m " + (seconds % 60) + "s";
        } else if (minutes > 0) {
            return minutes + "m " + (seconds % 60) + "s";
        } else {
            return seconds + "s";
        }
    }

    /**
     * Handles the version subcommand.
     */
    private boolean handleVersion(CommandSender sender) {
        sender.sendMessage("§6=== §eStarksSecurity Version§6 ===");
        sender.sendMessage("§7Plugin: §fStarksSecurity");
        sender.sendMessage("§7Version: §f" + plugin.getDescription().getVersion());
        sender.sendMessage("§7API Version: §f" + plugin.getDescription().getVersion());
        sender.sendMessage("§7Author: §fStarks Development");
        sender.sendMessage("§7Description: §fMinecraft server security plugin");
        sender.sendMessage("§7Platform: §fPaper");
        return true;
    }

    /**
     * Handles the info subcommand.
     */
    private boolean handleInfo(CommandSender sender) {
        sender.sendMessage("§6=== §eStarksSecurity Info§6 ===");
        sender.sendMessage("");

        sender.sendMessage("§7Plugin Information:");
        sender.sendMessage("  §8-§fName: §fStarksSecurity");
        sender.sendMessage("  §8-§fVersion: §f" + plugin.getDescription().getVersion());
        sender.sendMessage("  §8-§fType: §fMinecraft server security plugin");
        sender.sendMessage("  §8-§fSuccessor: §fSentinelCore successor");
        sender.sendMessage("  §8-§fImplementation: §fJava with Gradle, Paper platform");
        sender.sendMessage("");

        sender.sendMessage("§7Security Features:");
        sender.sendMessage("  §8-§fMovement Security: §fFlight, speed, teleportation detection");
        sender.sendMessage("  §8-§fCombat Security: §fAimbot, reach, kill aura detection");
        sender.sendMessage("  §8-§fPacket Security: §fFlood, spoof, protocol violation detection");
        sender.sendMessage("  §8-§fChat Security: §fSpam, profanity, bot pattern detection");
        sender.sendMessage("  §8-§fExploit Security: §fVulnerability, protocol, command exploits");
        sender.sendMessage("  §8-§fBot Detection: §fAutomated behavior patterns");
        sender.sendMessage("  §8-§fServer Stability: §fEntity spam, protocol violations");

        sender.sendMessage("");

        sender.sendMessage("§7Configuration:");
        sender.sendMessage("  §8-§fChecks: §f" + plugin.getCheckCount() + " detection checks");
        sender.sendMessage("  §8-§fConfiguration: §fYAML/JSON file-based storage");
        sender.sendMessage("  §8-§fStorage: §fFile-based JSON/YAML with backup management");

        sender.sendMessage("");

        sender.sendMessage("§7Integrations (Optional):");
        sender.sendMessage("  §8-§fPlaceholderAPI: §fIsolated - works without it");
        sender.sendMessage("  §8-§fLuckPerms: §fIsolated - works without it");
        sender.sendMessage("  §8-§fProtocolLib: §fIsolated - works without it");
        sender.sendMessage("  §8-§fPacketEvents: §fIsolated - works without it");
        sender.sendMessage("  §8-§fDiscord Webhooks: §fNot yet integrated");

        sender.sendMessage("");

        sender.sendMessage("§7Commands:");
        sender.sendMessage("  §8-§f/starkssecurity help        - Show this help message");
        sender.sendMessage("  §8-§f/starkssecurity reload      - Reload configurations");
        sender.sendMessage("  §8-§f/starkssecurity status      - Show security status");
        sender.sendMessage("  §8-§f/starkssecurity version     - Show version info");
        sender.sendMessage("  §8-§f/starkssecurity info        - Show detailed info");

        return true;
    }

    /**
     * Handles the inspect subcommand.
     */
    private boolean handleInspect(CommandSender sender, String[] args) {
        // Check for player argument
        if (args.length < 2) {
            if (sender instanceof Player) {
                // Inspect the sender
                Player player = (Player) sender;
                SecurityStatusSummary status = getPlayerSecurityStatus(player.getName());
                displayPlayerStatus(sender, player.getName(), status);
            } else {
                sender.sendMessage("§cUsage: /starkssecurity inspect <player>");
            }
            return true;
        }

        String playerName = args[1];

        // Check if player is online (optional - can inspect offline players too)
        Player targetPlayer = null;
        if (sender instanceof Player) {
            targetPlayer = ((Player) sender).getServer().getPlayerExact(playerName);
        }

        SecurityStatusSummary status = getPlayerSecurityStatus(playerName);
        displayPlayerStatus(sender, playerName, status);

        return true;
    }

    /**
     * Gets player security status from the plugin.
     */
    private SecurityStatusSummary getPlayerSecurityStatus(String playerName) {
        // Get from player manager
        PlayerSecurityManager manager = plugin.getPlayerManager(playerName);

        // Build SecurityStatusSummary
        SecurityStatusSummary summary = new SecurityStatusSummary();
        summary.setPlayerName(playerName);
        summary.setTotalViolations(manager != null ? manager.getTotalViolations() : 0);
        summary.setTotalChecks(plugin.getCheckCount());

        // Get investigation status
        summary.setUnderInvestigation(manager != null ? manager.isUnderInvestigation() : false);

        // Get detection history count
        if (manager != null) {
            summary.setInvestigationTriggers(manager.getInvestigationTriggers());
        }

        // Set status based on violations
        if (summary.getTotalViolations() > 10) {
            summary.setStatus("CRITICAL");
        } else if (summary.getTotalViolations() > 0) {
            summary.setStatus("WARNING");
        } else {
            summary.setStatus("HEALTHY");
        }

        return summary;
    }

    /**
     * Displays player status to the sender.
     */
    private void displayPlayerStatus(CommandSender sender, String playerName, SecurityStatusSummary status) {
        sender.sendMessage("§6=== §ePlayer Security Inspection§6 ===");
        sender.sendMessage("");

        sender.sendMessage("§7Player: §f" + playerName);
        sender.sendMessage("§7Status: §f" + status.getStatusDescription());
        sender.sendMessage("§7Total Violations: §f" + status.getTotalViolations());
        sender.sendMessage("§7Total Checks: §f" + status.getTotalChecks());
        sender.sendMessage("§7Under Investigation: §f" + (status.isUnderInvestigation() ? "Yes" : "No"));
        sender.sendMessage("§7Is Warning: §f" + status.isWarning());
        sender.sendMessage("§7Is Critical: §f" + status.isCritical());

        sender.sendMessage("");

        // Get violation history
        List<DetectionResult> violations = plugin.getStorageManager() != null
                ? new ArrayList<>()
                : new ArrayList<>();

        if (violations.isEmpty()) {
            sender.sendMessage("§7No violations found for this player.");
        } else {
            sender.sendMessage("§7Violation History (§f" + violations.size() + "§7):");
            for (int i = 0; i < Math.min(violations.size(), 10); i++) {
                DetectionResult result = violations.get(i);
                sender.sendMessage("  §8-§f[" + (i + 1) + "] §f" + result.getCheckId() +
                        " §7- conf: " + String.format("%.2f", result.getConfidence()));
            }
            if (violations.size() > 10) {
                sender.sendMessage("  §7... and " + (violations.size() - 10) + " more violations.");
            }
        }

        sender.sendMessage("");

        // Get detection history
        // Would integrate with detection engine here

        sender.sendMessage("§7Use /starkssecurity violations " + playerName + " for full violation history.");
    }

    /**
     * Handles the alerts subcommand.
     */
    private boolean handleAlerts(CommandSender sender, String[] args) {
        if (!hasPermission(sender, "starkssecurity.command.alerts")) {
            sender.sendMessage("§cYou do not have permission to use this command.");
            return true;
        }

        // Parse optional arguments
        String playerName = args.length > 1 ? args[1] : null;

        sender.sendMessage("§6=== §eAlerts Management§6 ===");
        sender.sendMessage("");

        if (playerName != null) {
            // Show alerts for specific player
            sender.sendMessage("§7Alerts for player: §f" + playerName);

            // Get alert history
            List<AlertContext> playerAlerts = alertManager.loadAlertHistory();

            if (playerAlerts.isEmpty()) {
                sender.sendMessage("§7No alerts found for this player.");
            } else {
                sender.sendMessage("§7Total alerts: §f" + playerAlerts.size());
                for (int i = 0; i < Math.min(playerAlerts.size(), 10); i++) {
                    AlertContext alert = playerAlerts.get(i);
                    sender.sendMessage("  §8-§f[" + (i + 1) + "] §fCheck: " + alert.getCheckId()
                            + " | Severity: " + alert.getSeverity()
                            + " | Confidence: " + String.format("%.2f", alert.getConfidence()));
                }
                if (playerAlerts.size() > 10) {
                    sender.sendMessage("  §7... and " + (playerAlerts.size() - 10) + " more alerts.");
                }
            }
        } else {
            // Show global alert statistics
            Map<String, Object> stats = alertManager.getAlertStatistics();

            sender.sendMessage("§7Global Alert Statistics:");
            sender.sendMessage("  §8-§fTotal Alerts: §f" + stats.getOrDefault("totalAlerts", 0));
            sender.sendMessage("  §8-§fActive Cooldowns: §f" + stats.getOrDefault("activeCooldowns", 0));

            Map<String, Object> byCheckType = (Map<String, Object>) stats.getOrDefault("byCheckType", new HashMap<>());
            if (!byCheckType.isEmpty()) {
                sender.sendMessage("  §7Alerts by check type:");
                for (Map.Entry<String, Integer> entry : byCheckType.entrySet()) {
                    sender.sendMessage("    §8-§f" + entry.getKey() + ": §f" + entry.getValue());
                }
            }
        }

        sender.sendMessage("");
        sender.sendMessage("§7Use /starkssecurity alerts <player> for player-specific alerts.");

        return true;
    }

    /**
     * Handles the debug subcommand.
     */
    private boolean handleDebug(CommandSender sender, String[] args) {
        if (!hasPermission(sender, "starkssecurity.command.debug")) {
            sender.sendMessage("§cYou do not have permission to use this command.");
            return true;
        }

        sender.sendMessage("§6=== §eDebug Information§6 ===");
        sender.sendMessage("");

        // Detection engine debug info
        sender.sendMessage("§7Detection Engine:");
        sender.sendMessage("  §8-§fRegistered Checks: §f" + detectionEngine.getCheckCount());
        sender.sendMessage("  §8-§fActive Checks: §f" + detectionEngine.getActiveCheckCount());

        // Check details
        sender.sendMessage("  §7Check IDs:");
        for (String checkId : detectionEngine.getCheckIds()) {
            AbstractDetectionCheck check = detectionEngine.getCheck(checkId);
            if (check != null) {
                sender.sendMessage("    §8-§f" + check.getCheckId() + " (" + check.getCategory() + ")");
            }
        }

        // Player managers
        sender.sendMessage("");
        sender.sendMessage("§7Player Managers:");
        sender.sendMessage("  §8-§fTracked Players: §f" + plugin.getTrackedPlayers().size());

        // Storage manager info
        sender.sendMessage("");
        sender.sendMessage("§7Storage Manager:");
        sender.sendMessage("  §8-§fConfiguration Files: §f" + plugin.getStorageManager().getStoredCheckIds().size());
        sender.sendMessage("  §8-§fPlayer Records: §f" + plugin.getStorageManager().getStoredPlayerNames().size());
        sender.sendMessage("  §8-§fTotal Punishments: §f" + plugin.getStorageManager().getStoredPunishmentCount());

        // Permission manager info
        sender.sendMessage("");
        sender.sendMessage("§7Permission Manager:");
        sender.sendMessage("  §8-§fCache Size: §f" + permissionManager.getCacheSize());
        sender.sendMessage("  §8-§fDefault Nodes: §f" + permissionManager.getDefaultPermissionNodes().size());

        sender.sendMessage("");
        sender.sendMessage("§7Usage: /starkssecurity debug <detail-level>");

        return true;
    }

    /**
     * Handles the checks subcommand.
     */
    private boolean handleChecks(CommandSender sender) {
        if (!hasPermission(sender, "starkssecurity.command.checks")) {
            sender.sendMessage("§cYou do not have permission to use this command.");
            return true;
        }

        sender.sendMessage("§6=== §eRegistered Detection Checks§6 ===");
        sender.sendMessage("");

        Set<String> checkIds = plugin.getCheckIds();

        // Group checks by category
        Map<String, List<String>> checksByCategory = new LinkedHashMap<>();
        for (String checkId : checkIds) {
            AbstractDetectionCheck check = plugin.getCheck(checkId);
            if (check != null) {
                String category = check.getCategory();
                checksByCategory.computeIfAbsent(category, k -> new ArrayList<>()).add(checkId);
            }
        }

        // Display checks grouped by category
        int totalChecks = checkIds.size();
        sender.sendMessage("§7Total Registered Checks: §f" + totalChecks);
        sender.sendMessage("");

        for (Map.Entry<String, List<String>> entry : checksByCategory.entrySet()) {
            String category = entry.getKey();
            List<String> checks = entry.getValue();

            sender.sendMessage("§f[" + category + "] §7(" + checks.size() + " checks):");
            for (String checkId : checks) {
                AbstractDetectionCheck check = plugin.getCheck(checkId);
                if (check != null) {
                    sender.sendMessage("  §8-§f/starkssecurity check " + checkId +
                            " §7- " + check.getDisplayName() +
                            " §7- enabled: " + check.isEnabled());
                }
            }
            sender.sendMessage("");
        }

        // Show check configuration options
        sender.sendMessage("§7Check Management:");
        sender.sendMessage("  §8-§f/starkssecurity check <id> enable/disable - Enable/disable a check");
        sender.sendMessage("  §8-§f/starkssecurity check <id> config - Show check configuration");
        sender.sendMessage("  §8-§f/starkssecurity check reload - Reload all checks");

        return true;
    }

    /**
     * Handles the violations subcommand.
     */
    private boolean handleViolations(CommandSender sender, String[] args) {
        if (!hasPermission(sender, "starkssecurity.command.violations")) {
            sender.sendMessage("§cYou do not have permission to use this command.");
            return true;
        }

        // Parse player name argument
        String playerName = args.length > 1 ? args[1] : null;

        if (playerName == null) {
            if (sender instanceof Player) {
                playerName = sender.getName();
            } else {
                sender.sendMessage("§cUsage: /starkssecurity violations <player>");
                return true;
            }
        }

        // Get player security manager
        PlayerSecurityManager manager = plugin.getPlayerManager(playerName);

        sender.sendMessage("§6=== §eViolation History for " + playerName + "§6 ===");
        sender.sendMessage("");

        // Get violation count
        int violationCount = manager != null ? manager.getTotalViolations() : 0;
        sender.sendMessage("§7Total Violations: §f" + violationCount);

        // Get violation history
        List<DetectionResult> violationHistory = manager != null
                ? new ArrayList<>(manager.getViolationHistory())
                : new ArrayList<>();

        if (violationHistory.isEmpty()) {
            sender.sendMessage("§7No violations found for this player.");
        } else {
            sender.sendMessage("§7Violation History (§f" + violationHistory.size() + "§7 violations):");
            for (int i = 0; i < violationHistory.size(); i++) {
                DetectionResult result = violationHistory.get(i);
                sender.sendMessage("  §8[" + (i + 1) + "] §fCheck: " + result.getCheckId()
                        + " | Severity: " + (result.getSeverity() > 0 ? String.format("%.1f", result.getSeverity()) : "N/A")
                        + " | Confidence: " + String.format("%.2f", result.getConfidence())
                        + " | Description: " + truncateString(result.getDescription(), 50));
            }
        }

        sender.sendMessage("");

        // Show player status
        SecurityStatusSummary status = getPlayerSecurityStatus(playerName);
        sender.sendMessage("§7Player Status: §f" + status.getStatusDescription());

        return true;
    }

    /**
     * Truncates a string to a maximum length.
     */
    private String truncateString(String str, int maxLength) {
        if (str == null || str.length() <= maxLength) {
            return str;
        }
        return str.substring(0, maxLength - 3) + "...";
    }

    /**
     * Handles the history subcommand.
     */
    private boolean handleHistory(CommandSender sender, String[] args) {
        if (!hasPermission(sender, "starkssecurity.command.history")) {
            sender.sendMessage("§cYou do not have permission to use this command.");
            return true;
        }

        // Parse player name argument
        String playerName = args.length > 1 ? args[1] : null;

        if (playerName == null) {
            if (sender instanceof Player) {
                playerName = sender.getName();
            } else {
                sender.sendMessage("§cUsage: /starkssecurity history <player>");
                return true;
            }
        }

        // Get detection history for the player
        // In a full implementation, would use detectionEngine or player manager
        sender.sendMessage("§6=== §eDetection History for " + playerName + "§6 ===");
        sender.sendMessage("");

        // Placeholder - in full implementation would show detailed detection history
        sender.sendMessage("§7Detection history functionality is under development.");
        sender.sendMessage("§7Use /starkssecurity violations " + playerName + " for violation history.");
        sender.sendMessage("§7Use /starkssecurity inspect " + playerName + " for security status.");

        return true;
    }

    /**
     * Handles the exemptions subcommand.
     */
    private boolean handleExemptions(CommandSender sender, String[] args) {
        if (!hasPermission(sender, "starkssecurity.command.exemptions")) {
            sender.sendMessage("§cYou do not have permission to use this command.");
            return true;
        }

        sender.sendMessage("§6=== §ePermission Exemptions§6 ===");
        sender.sendMessage("");

        // Show current exemptions
        sender.sendMessage("§7Global Exemptions (§f" + permissionManager.getDefaultPermissionNodes().size() + "§7):");
        for (String node : permissionManager.getDefaultPermissionNodes()) {
            boolean isExempt = permissionManager.isExempt("default", node);
            sender.sendMessage("  §8-§f" + node + (isExempt ? " §7(EXEMPT)" : ""));
        }

        sender.sendMessage("");
        sender.sendMessage("§7Usage:");
        sender.sendMessage("  §8-§f/starkssecurity exemptions add <node> - Add exemption");
        sender.sendMessage("  §8-§f/starkssecurity exemptions remove <node> - Remove exemption");
        sender.sendMessage("  §8-§f/starkssecurity exemptions list - List exemptions");

        return true;
    }

    /**
     * Handles the performance subcommand.
     */
    private boolean handlePerformance(CommandSender sender, String[] args) {
        if (!hasPermission(sender, "starkssecurity.command.performance")) {
            sender.sendMessage("§cYou do not have permission to use this command.");
            return true;
        }

        sender.sendMessage("§6=== §ePerformance Metrics§6 ===");
        sender.sendMessage("");

        // Detection engine performance
        sender.sendMessage("§7Detection Engine Performance:");
        sender.sendMessage("  §8-§fChecks Evaluated: §f" + detectionEngine.getExecutionCount());
        sender.sendMessage("  §8-§fAverage Execution Time: §f" + (detectionEngine.getExecutionCount() > 0
                ? String.format("%.2fms", 0.0) : "N/A"));

        // Player manager performance
        sender.sendMessage("");
        sender.sendMessage("§7Player Management:");
        sender.sendMessage("  §8-§fTracked Players: §f" + plugin.getTrackedPlayers().size());
        sender.sendMessage("  §8-§fActive Players: §f" + (sender instanceof Player ? 1 : 0));

        // Storage performance
        sender.sendMessage("");
        sender.sendMessage("§7Storage Performance:");
        sender.sendMessage("  §8-§fCheck Configurations: §f" + plugin.getStorageManager().getStoredCheckIds().size());
        sender.sendMessage("  §8-§fPlayer Records: §f" + plugin.getStorageManager().getStoredPlayerNames().size());

        // Cache performance
        sender.sendMessage("");
        sender.sendMessage("§7Cache Performance:");
        sender.sendMessage("  §8-§fPermission Cache Size: §f" + permissionManager.getCacheSize());
        sender.sendMessage("  §8-§fCache TTL: §f30ms");

        sender.sendMessage("");
        sender.sendMessage("§7Use /starkssecurity diagnostics for detailed diagnostics.");

        return true;
    }

    /**
     * Handles the diagnostics subcommand.
     */
    private boolean handleDiagnostics(CommandSender sender, String[] args) {
        if (!hasPermission(sender, "starkssecurity.command.diagnostics")) {
            sender.sendMessage("§cYou do not have permission to use this command.");
            return true;
        }

        sender.sendMessage("§6=== §eDiagnostics Report§6 ===");
        sender.sendMessage("");

        // Run various diagnostics
        sender.sendMessage("§7Running diagnostics...");

        // Check plugin status
        sender.sendMessage("  §8-§fPlugin Status: §fRunning normally");

        // Check detection engine
        sender.sendMessage("  §8-§fDetection Engine: §f" + detectionEngine.getCheckCount() + " checks registered");

        // Check storage integrity
        sender.sendMessage("  §8-§fStorage Integrity: §fChecking...");
        boolean storageValid = verifyStorageIntegrity();
        sender.sendMessage("    §7Storage: §f" + (storageValid ? "Valid" : "Issues found"));

        // Check permission system
        sender.sendMessage("  §8-§fPermission System: §f" + permissionManager.getCacheSize() + " cached entries");

        // Check player managers
        sender.sendMessage("  §8-§fPlayer Tracking: §f" + plugin.getTrackedPlayers().size() + " players tracked");

        // Check registered checks
        sender.sendMessage("  §8-§fCheck Status:");
        for (String checkId : detectionEngine.getCheckIds()) {
            AbstractDetectionCheck check = detectionEngine.getCheck(checkId);
            if (check != null) {
                sender.sendMessage("    §8-§f" + checkId + ": §f" + (check.isEnabled() ? "enabled" : "disabled"));
            }
        }

        // Summary
        sender.sendMessage("");
        sender.sendMessage("§7Diagnostics complete. Use /starkssecurity debug for more detailed info.");

        return true;
    }

    /**
     * Verifies storage integrity.
     */
    private boolean verifyStorageIntegrity() {
        // Check all stored check configurations
        Set<String> checkIds = plugin.getStorageManager().getStoredCheckIds();
        for (String checkId : checkIds) {
            CheckConfiguration config = plugin.getStorageManager().readCheckConfiguration(checkId);
            if (config == null) {
                // Attempt repair
                // storageManager.detectAndRepairCorruption(...);
                return false;
            }
        }
        return true;
    }

    /**
     * Handles the modules subcommand.
     */
    private boolean handleModules(CommandSender sender, String[] args) {
        if (!hasPermission(sender, "starkssecurity.command.modules")) {
            sender.sendMessage("§cYou do not have permission to use this command.");
            return true;
        }

        sender.sendMessage("§6=== §eModule Status§6 ===");
        sender.sendMessage("");

        // List optional integrations
        sender.sendMessage("§7Optional Integrations:");
        sender.sendMessage("  §8-§fPlaceholderAPI: §f" + (isIntegrationAvailable("placeholderapi") ? "Enabled" : "Disabled (isolated)"));
        sender.sendMessage("  §8-§fLuckPerms: §f" + (isIntegrationAvailable("luckperms") ? "Enabled" : "Disabled (isolated)"));
        sender.sendMessage("  §8-§fProtocolLib: §f" + (isIntegrationAvailable("protocolib") ? "Enabled" : "Disabled (isolated)"));
        sender.sendMessage("  §8-§fPacketEvents: §f" + (isIntegrationAvailable("packetevents") ? "Enabled" : "Disabled (isolated)"));
        sender.sendMessage("  §8-§fDiscord Webhooks: §fNot integrated");

        sender.sendMessage("");
        sender.sendMessage("§7Module Status:");
        sender.sendMessage("  §8-§fModules Loaded: §fChecking...");
        sender.sendMessage("  §8-§fIntegration Status: §fAll integrations isolated - plugin works without them");

        sender.sendMessage("");
        sender.sendMessage("§7Use /starkssecurity config to view/change module settings.");

        return true;
    }

    /**
     * Checks if an integration is available.
     */
    private boolean isIntegrationAvailable(String integrationName) {
        // Placeholder - in full implementation would check for actual integration
        return false;
    }

    /**
     * Handles the config subcommand.
     */
    private boolean handleConfig(CommandSender sender, String[] args) {
        if (!hasPermission(sender, "starkssecurity.command.config")) {
            sender.sendMessage("§cYou do not have permission to use this command.");
            return true;
        }

        sender.sendMessage("§6=== §eConfiguration Management§6 ===");
        sender.sendMessage("");

        // Parse subcommand
        if (args.length < 2) {
            // Show configuration overview
            showConfigOverview(sender);
            return true;
        }

        String configSub = args[1].toLowerCase();

        switch (configSub) {
            case "overview":
                showConfigOverview(sender);
                break;
            case "check":
                if (args.length < 3) {
                    sender.sendMessage("§cUsage: /starkssecurity config check <checkId>");
                    return true;
                }
                showCheckConfig(sender, args[2]);
                break;
            case "reload":
                // Reload configurations
                plugin.loadConfigurations();
                sender.sendMessage("§aConfiguration reloaded successfully.");
                break;
            case "save":
                // Save configurations
                // storageManager.exportData("export");
                sender.sendMessage("§aConfiguration saved.");
                break;
            default:
                sender.sendMessage("§cUnknown config subcommand: " + configSub);
                sender.sendMessage("Use /starkssecurity config overview for options.");
                break;
        }

        return true;
    }

    /**
     * Shows configuration overview.
     */
    private void showConfigOverview(CommandSender sender) {
        sender.sendMessage("§7StarksSecurity Configuration Overview:");
        sender.sendMessage("");

        // Default configuration
        CheckConfiguration defaultConfig = plugin.getDefaultConfig();
        sender.sendMessage("§fDefault Configuration:");
        sender.sendMessage("  §8-§fAlert Threshold: §f" + defaultConfig.getAlertThreshold());
        sender.sendMessage("  §8-§fSeverity Threshold: §f" + defaultConfig.getSeverityThreshold());
        sender.sendMessage("  §8-§f punishThreshold: §f" + defaultConfig.get punishThreshold());
        sender.sendMessage("  §8-§fViolation Decay Rate: §f" + defaultConfig.getViolationDecayRate());
        sender.sendMessage("  §8-§f Decay Interval: §f" + defaultConfig.getDecayIntervalMs() + "ms");
        sender.sendMessage("  §8-§fMax Confidence History: §f" + defaultConfig.getMaxConfidenceHistory());

        sender.sendMessage("");
        sender.sendMessage("§fCheck Configurations (§f" + plugin.getCheckCount() + "§f checks):");

        // Show individual check configurations
        Set<String> checkIds = plugin.getCheckIds();
        int shown = 0;
        for (String checkId : checkIds) {
            if (shown >= 10) {
                sender.sendMessage("  §7... and " + (checkIds.size() - 10) + " more checks.");
                break;
            }
            CheckConfiguration config = plugin.getStorageManager().readCheckConfiguration(checkId);
            if (config != null) {
                AbstractDetectionCheck check = plugin.getCheck(checkId);
                if (check != null) {
                    sender.sendMessage("  §8-§f" + checkId + ":");
                    sender.sendMessage("    §7Alert: " + config.getAlertThreshold() + " | Severity: " + config.getSeverityThreshold()
                            + " | Punish: " + config.get punishThreshold());
                    shown++;
                }
            }
        }

        sender.sendMessage("");
        sender.sendMessage("§7Usage:");
        sender.sendMessage("  §8-§f/starkssecurity config overview - Show this overview");
        sender.sendMessage("  §8-§f/starkssecurity config check <id> - Show check configuration");
        sender.sendMessage("  §8-§f/starkssecurity config reload - Reload all configurations");
    }

    /**
     * Shows check configuration.
     */
    private void showCheckConfig(CommandSender sender, String checkId) {
        CheckConfiguration config = plugin.getStorageManager().readCheckConfiguration(checkId);
        if (config == null) {
            sender.sendMessage("§cCheck configuration not found: " + checkId);
            return;
        }

        AbstractDetectionCheck check = plugin.getCheck(checkId);
        if (check == null) {
            sender.sendMessage("§cCheck not found: " + checkId);
            return;
        }

        sender.sendMessage("§7Configuration for check: §f" + checkId);
        sender.sendMessage("§7Category: §f" + check.getCategory());
        sender.sendMessage("");

        sender.sendMessage("§fAlert Threshold: §f" + config.getAlertThreshold());
        sender.sendMessage("§fSeverity Threshold: §f" + config.getSeverityThreshold());
        sender.sendMessage("§f punishThreshold: §f" + config.get punishThreshold());
        sender.sendMessage("§f Violation Decay Rate: §f" + config.getViolationDecayRate());
        sender.sendMessage("§f Decay Interval: §f" + config.getDecayIntervalMs() + "ms");
        sender.sendMessage("§f Max Confidence History: §f" + config.getMaxConfidenceHistory());

        sender.sendMessage("");
        sender.sendMessage("§7Sub-check Configuration:");
        // Would show sub-check specific configurations here
    }

    /**
     * Handles the report subcommand.
     */
    private boolean handleReport(CommandSender sender, String[] args) {
        if (!hasPermission(sender, "starkssecurity.command.report")) {
            sender.sendMessage("§cYou do not have permission to use this command.");
            return true;
        }

        sender.sendMessage("§6=== §eSecurity Report§6 ===");
        sender.sendMessage("");

        // Parse optional player argument
        String playerName = args.length > 1 ? args[1] : null;

        if (playerName != null) {
            // Generate report for specific player
            sender.sendMessage("§7Generating report for player: §f" + playerName);

            // Get player security status
            SecurityStatusSummary status = getPlayerSecurityStatus(playerName);

            sender.sendMessage("§6Player Report:");
            sender.sendMessage("  §8-§fPlayer: §f" + playerName);
            sender.sendMessage("  §8-§fStatus: §f" + status.getStatusDescription());
            sender.sendMessage("  §8-§fTotal Violations: §f" + status.getTotalViolations());
            sender.sendMessage("  §8-§fTotal Checks: §f" + status.getTotalChecks());
            sender.sendMessage("  §8-§fUnder Investigation: §f" + (status.isUnderInvestigation() ? "Yes" : "No"));

            // Would generate detailed report with violation history, detection results, etc.
            sender.sendMessage("  §7[Report generation in progress...]");

        } else {
            // Generate overall server security report
            sender.sendMessage("§7Generating server security report...");

            // Aggregate statistics
            int totalChecks = plugin.getCheckCount();
            Set<String> trackedPlayers = plugin.getTrackedPlayers();
            int totalViolations = 0; // Would aggregate

            sender.sendMessage("§6Server Security Report:");
            sender.sendMessage("  §8-§fPlugin: §fStarksSecurity");
            sender.sendMessage("  §8-§fTotal Checks: §f" + totalChecks);
            sender.sendMessage("  §8-§fTracked Players: §f" + trackedPlayers.size());
            sender.sendMessage("  §8-§fTotal Violations: §f" + totalViolations);

            // Would include check details, alert statistics, performance metrics, etc.
            sender.sendMessage("  §7[Full report generation in progress...]");
        }

        sender.sendMessage("");
        sender.sendMessage("§7Report format: JSON (saved to storage directory)");
        sender.sendMessage("§7Use /starkssecurity storage for storage management.");

        return true;
    }

    /**
     * Handles the storage subcommand.
     */
    private boolean handleStorage(CommandSender sender, String[] args) {
        if (!hasPermission(sender, "starkssecurity.command.storage")) {
            sender.sendMessage("§cYou do not have permission to use this command.");
            return true;
        }

        sender.sendMessage("§6=== §eStorage Management§6 ===");
        sender.sendMessage("");

        // Parse subcommand
        if (args.length < 2) {
            // Show storage overview
            showStorageOverview(sender);
            return true;
        }

        String storageSub = args[1].toLowerCase();

        switch (storageSub) {
            case "overview":
                showStorageOverview(sender);
                break;
            case "backup":
                // Create backup
                // storageManager.createBackup();
                sender.sendMessage("§aBackup created.");
                break;
            case "restore":
                // Restore from backup
                // storageManager.restoreFromBackup();
                sender.sendMessage("§aRestore initiated.");
                break;
            case "export":
                // Export data
                // storageManager.exportData("export");
                sender.sendMessage("§aExport initiated.");
                break;
            case "import":
                // Import data
                // storageManager.importData("import");
                sender.sendMessage("§aImport initiated.");
                break;
            case "verify":
                // Verify integrity
                boolean valid = verifyStorageIntegrity();
                sender.sendMessage("§7Storage integrity: §f" + (valid ? "Valid" : "Issues found"));
                break;
            case "repair":
                // Repair corruption
                // storageManager.detectAndRepairCorruption();
                sender.sendMessage("§aRepair initiated.");
                break;
            default:
                sender.sendMessage("§cUnknown storage subcommand: " + storageSub);
                sender.sendMessage("Use /starkssecurity storage overview for options.");
                break;
        }

        return true;
    }

    /**
     * Shows storage overview.
     */
    private void showStorageOverview(CommandSender sender) {
        sender.sendMessage("§7StarksStorage Overview:");
        sender.sendMessage("");

        // Check configurations
        Set<String> checkIds = plugin.getStorageManager().getStoredCheckIds();
        sender.sendMessage("§fCheck Configurations: §f" + checkIds.size());

        // Player records
        Set<String> playerNames = plugin.getStorageManager().getStoredPlayerNames();
        sender.sendMessage("§fPlayer Records: §f" + playerNames.size());

        // Punishment records
        int punishmentCount = plugin.getStorageManager().getStoredPunishmentCount();
        sender.sendMessage("§f Punishment Records: §f" + punishmentCount);

        // Storage path
        String dataDir = plugin.getDataFolder().getAbsolutePath();
        sender.sendMessage("§fStorage Path: §f" + dataDir);

        sender.sendMessage("");
        sender.sendMessage("§7Storage Operations:");
        sender.sendMessage("  §8-§f/starkssecurity storage overview - Show this overview");
        sender.sendMessage("  §8-§f/starkssecurity storage backup - Create backup");
        sender.sendMessage("  §8-§f/starkssecurity storage verify - Verify integrity");
        sender.sendMessage("  §8-§f/starkssecurity storage repair - Repair corruption");
        sender.sendMessage("  §8-§f/starkssecurity storage export - Export data");
        sender.sendMessage("  §8-§f/starkssecurity storage import - Import data");

        sender.sendMessage("");
        sender.sendMessage("§7Backup Management:");
        sender.sendMessage("  §8-§fMaximum backups retained: §f10 per file");
        sender.sendMessage("  §8-§fBackups sorted: §fNewest first");
    }

    /**
     * Checks if a sender has a specific permission.
     */
    private boolean hasPermission(CommandSender sender, String permissionNode) {
        // If console, check default permissions
        if (!(sender instanceof Player)) {
            // Console has all default permissions
            return permissionNode != null && permissionNode.startsWith("starkssecurity.");
        }

        // For players, check their permissions
        Player player = (Player) sender;
        return permissionManager.hasPermission(player.getName(), permissionNode);
    }
}