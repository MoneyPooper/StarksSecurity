package com.starkssecurity.commands;

import com.starkssecurity.core.*;
import com.starkssecurity.core.detection.*;
import com.starkssecurity.core.alert.*;
import com.starkssecurity.core.network.*;
import com.starkssecurity.core.player.*;
import com.starkssecurity.core.permission.*;
import com.starkssecurity.core.storage.*;
import org.bukkit.*;
import org.bukkit.command.*;
import java.util.*;
import java.util.stream.*;

public class SecurityCommandCompleter implements TabCompleter {

    private final StarksSecurityMain plugin;
    private final PermissionManager permissionManager;
    private final CheckRegistry checkRegistry;
    private final DetectionManager detectionManager;
    private final AlertManager alertManager;
    private final StorageManager storageManager;
    private final PlayerSecurityManager playerSecurityManager;

    public SecurityCommandCompleter(StarksSecurityMain plugin,
                                    PermissionManager permissionManager,
                                    CheckRegistry checkRegistry,
                                    DetectionManager detectionManager,
                                    AlertManager alertManager,
                                    StorageManager storageManager,
                                    PlayerSecurityManager playerSecurityManager) {
        this.plugin = plugin;
        this.permissionManager = permissionManager;
        this.checkRegistry = checkRegistry;
        this.detectionManager = detectionManager;
        this.alertManager = alertManager;
        this.storageManager = storageManager;
        this.playerSecurityManager = playerSecurityManager;
    }

    @Override
    public List<String> onTabComplete(CommandSender sender, CommandCommand cmd, String label, String[] args) {
        if (args.length <= 1) {
            return completeCommand(args);
        }

        String subCommand = args[0].toLowerCase();

        switch (subCommand) {
            case "inspect":
                return completeInspect(args);
            case "alerts":
                return completeAlerts(args);
            case "debug":
                return completeDebug(args);
            case "checks":
                return completeChecks(args);
            case "violations":
                return completeViolations(args);
            case "history":
                return completeHistory(args);
            case "exemptions":
                return completeExemptions(args);
            case "performance":
                return completePerformance(args);
            case "diagnostics":
                return completeDiagnostics(args);
            case "modules":
                return completeModules(args);
            case "config":
                return completeConfig(args);
            case "storage":
                return completeStorage(args);
            default:
                return completeCommand(args);
        }
    }

    private List<String> completeCommand(String[] args) {
        List<String> completions = new ArrayList<>();
        String partial = args.length > 0 ? args[args.length - 1] : "";

        if (senderHasPermission(sender, "starkssecurity.command.help")) {
            completions.add("help");
        }
        if (senderHasPermission(sender, "starkssecurity.command.reload")) {
            completions.add("reload");
        }
        if (senderHasPermission(sender, "starkssecurity.command.status")) {
            completions.add("status");
        }
        if (senderHasPermission(sender, "starkssecurity.command.version")) {
            completions.add("version");
        }
        if (senderHasPermission(sender, "starkssecurity.command.info")) {
            completions.add("info");
        }
        if (senderHasPermission(sender, "starkssecurity.command.inspect")) {
            completions.add("inspect");
        }
        if (senderHasPermission(sender, "starkssecurity.command.alerts")) {
            completions.add("alerts");
        }
        if (senderHasPermission(sender, "starkssecurity.command.debug")) {
            completions.add("debug");
        }
        if (senderHasPermission(sender, "starkssecurity.command.checks")) {
            completions.add("checks");
        }
        if (senderHasPermission(sender, "starkssecurity.command.violations")) {
            completions.add("violations");
        }
        if (senderHasPermission(sender, "starkssecurity.command.history")) {
            completions.add("history");
        }
        if (senderHasPermission(sender, "starkssecurity.command.exemptions")) {
            completions.add("exemptions");
        }
        if (senderHasPermission(sender, "starkssecurity.command.performance")) {
            completions.add("performance");
        }
        if (senderHasPermission(sender, "starkssecurity.command.diagnostics")) {
            completions.add("diagnostics");
        }
        if (senderHasPermission(sender, "starkssecurity.command.modules")) {
            completions.add("modules");
        }
        if (senderHasPermission(sender, "starkssecurity.command.config")) {
            completions.add("config");
        }
        if (senderHasPermission(sender, "starkssecurity.command.report")) {
            completions.add("report");
        }
        if (senderHasPermission(sender, "starkssecurity.command.storage")) {
            completions.add("storage");
        }

        return completions.stream()
                .filter(c -> c.startsWith(partial))
                .collect(Collectors.toList());
    }

    private boolean senderHasPermission(CommandSender sender, String permission) {
        if (sender instanceof Player) {
            return permissionManager.hasPermission((BukkitPlayer) sender, permission);
        }
        return true; // Console has all permissions
    }

    private List<String> completeInspect(String[] args) {
        List<String> completions = new ArrayList<>();
        String partial = args.length > 1 ? args[args.length - 1] : "";

        // Get online players for completion
        if (Bukkit.getOnlinePlayers().size() > 0) {
            for (Player p : Bukkit.getOnlinePlayers()) {
                completions.add(p.getName());
            }
        }

        return completions.stream()
                .filter(c -> c.startsWith(partial))
                .collect(Collectors.toList());
    }

    private List<String> completeAlerts(String[] args) {
        List<String> completions = new ArrayList<>();
        String partial = args.length > 1 ? args[args.length - 1] : "";

        if (args.length >= 2 && args[1].equals("forcheck")) {
            if (args.length >= 3) {
                String checkPartial = args[2];
                Set<String> checkIds = checkRegistry.getCheckIds();
                for (String checkId : checkIds) {
                    if (checkId.startsWith(checkPartial)) {
                        completions.add(checkId);
                    }
                }
            } else {
                completions.add("list");
            }
        }

        return completions.stream()
                .filter(c -> c.startsWith(partial))
                .collect(Collectors.toList());
    }

    private List<String> completeDebug(String[] args) {
        List<String> completions = new ArrayList<>();
        String partial = args.length > 1 ? args[args.length - 1] : "";

        Set<String> checkIds = checkRegistry.getCheckIds();
        for (String checkId : checkIds) {
            if (checkId.startsWith(partial)) {
                completions.add(checkId);
            }
        }

        return completions;
    }

    private List<String> completeChecks(String[] args) {
        List<String> completions = new ArrayList<>();
        String partial = args.length > 1 ? args[args.length - 1] : "";

        Set<String> checkIds = checkRegistry.getCheckIds();
        for (String checkId : checkIds) {
            if (checkId.startsWith(partial)) {
                completions.add(checkId);
            }
            // Also add sub-commands
            completions.add("list");
            completions.add("status");
        }

        return completions.stream()
                .filter(c -> c.startsWith(partial))
                .collect(Collectors.toList());
    }

    private List<String> completeViolations(String[] args) {
        List<String> completions = new ArrayList<>();
        String partial = args.length > 1 ? args[args.length - 1] : "";

        if (args.length >= 2) {
            // Player names
            if (Bukkit.getOnlinePlayers().size() > 0) {
                for (Player p : Bukkit.getOnlinePlayers()) {
                    completions.add(p.getName());
                }
            }
        }

        return completions.stream()
                .filter(c -> c.startsWith(partial))
                .collect(Collectors.toList());
    }

    private List<String> completeHistory(String[] args) {
        List<String> completions = new ArrayList<>();
        String partial = args.length > 1 ? args[args.length - 1] : "";

        if (args.length >= 2 && !args[1].isEmpty()) {
            String playerPartial = args[1];
            if (Bukkit.getOnlinePlayers().size() > 0) {
                for (Player p : Bukkit.getOnlinePlayers()) {
                    if (p.getName().startsWith(playerPartial)) {
                        completions.add(p.getName());
                    }
                }
            }
        }

        return completions.stream()
                .filter(c -> c.startsWith(partial))
                .collect(Collectors.toList());
    }

    private List<String> completeExemptions(String[] args) {
        List<String> completions = new ArrayList<>();
        String partial = args.length > 1 ? args[args.length - 1] : "";

        if (args.length >= 2 && !args[1].isEmpty()) {
            String playerPartial = args[1];
            if (Bukkit.getOnlinePlayers().size() > 0) {
                for (Player p : Bukkit.getOnlinePlayers()) {
                    if (p.getName().startsWith(playerPartial)) {
                        completions.add(p.getName());
                    }
                }
            }
        }

        return completions.stream()
                .filter(c -> c.startsWith(partial))
                .collect(Collectors.toList());
    }

    private List<String> completePerformance(String[] args) {
        List<String> completions = new ArrayList<>();
        String partial = args.length > 1 ? args[args.length - 1] : "";

        // No additional args needed for performance
        return completions;
    }

    private List<String> completeDiagnostics(String[] args) {
        List<String> completions = new ArrayList<>();
        String partial = args.length > 1 ? args[args.length - 1] : "";

        // No additional args needed for diagnostics
        return completions;
    }

    private List<String> completeModules(String[] args) {
        List<String> completions = new ArrayList<>();
        String partial = args.length > 1 ? args[args.length - 1] : "";

        // List check IDs for completion
        if (checkRegistry != null) {
            Set<String> checkIds = checkRegistry.getCheckIds();
            for (String checkId : checkIds) {
                if (checkId.startsWith(partial)) {
                    completions.add(checkId);
                }
            }
        }

        return completions;
    }

    private List<String> completeConfig(String[] args) {
        List<String> completions = new ArrayList<>();
        String partial = args.length > 1 ? args[args.length - 1] : "";

        if (args.length >= 2) {
            String settingPartial = args[1];
            completions.add("alerts");
            completions.add("checks");
            completions.add("punishment");
            completions.add("storage");

            // Filter by partial match
            List<String> filtered = completions.stream()
                    .filter(c -> c.startsWith(settingPartial))
                    .collect(Collectors.toList());
            return filtered;
        }

        return completions;
    }

    private List<String> completeStorage(String[] args) {
        List<String> completions = new ArrayList<>();
        String partial = args.length > 1 ? args[args.length - 1] : "";

        // List storage files
        if (storageManager != null) {
            for (String fileName : storageManager.getStorageFiles().keySet()) {
                if (fileName.startsWith(partial)) {
                    completions.add(fileName);
                }
            }
        }

        return completions;
    }
}