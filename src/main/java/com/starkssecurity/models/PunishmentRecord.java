package com.starkssecurity.models;

/**
 * Record of a punishment action taken against a player for a specific check violation.
 * Contains all relevant data about the punishment including severity, action taken,
 * duration (if temporary), and timestamps for tracking and escalation purposes.
 * <p>
 * Punishment escalation chain: NONE -> WARNING -> KICK -> BAN -> TEMPORARY_BAN
 * Each escalation step increases the severity and duration of the penalty.
 */
public class PunishmentRecord {

    /** The player's name who received the punishment */
    private final String playerName;

    /** The check ID that triggered the punishment */
    private final String checkId;

    /** The detection result that led to this punishment */
    private final DetectionResult detectionResult;

    /** The severity of the punishment */
    private final PunishmentSeverity severity;

    /** When the punishment was recorded (epoch milliseconds) */
    private final long timestamp;

    /** The punishment action that was taken */
    private final PunishmentAction actionTaken;

    /** Duration of the punishment in milliseconds (0 if permanent/not applicable) */
    private final long duration;

    /**
     * Constructs a new PunishmentRecord with the specified parameters.
     *
     * @param playerName    the player's name
     * @param checkId       the check ID that triggered the punishment
     * @param detectionResult the detection result containing violation data
     * @param severity      the punishment severity level
     * @param actionTaken   the punishment action taken
     * @param duration      the duration in milliseconds (0 if permanent)
     */
    public PunishmentRecord(String playerName, String checkId, DetectionResult detectionResult,
                            PunishmentSeverity severity, PunishmentAction actionTaken, long duration) {
        this.playerName = playerName != null ? playerName : "Unknown";
        this.checkId = checkId != null ? checkId : "unknown";
        this.detectionResult = detectionResult != null ? detectionResult : new DetectionResult(false, 0.0f, 0.0f);
        this.severity = severity != null ? severity : PunishmentSeverity.NONE;
        this.actionTaken = actionTaken != null ? actionTaken : PunishmentAction.NONE;
        this.duration = duration >= 0 ? duration : 0L;
        this.timestamp = System.currentTimeMillis();
    }

    // Getters

    public String getPlayerName() {
        return playerName;
    }

    public String getCheckId() {
        return checkId;
    }

    public DetectionResult getDetectionResult() {
        return detectionResult;
    }

    public PunishmentSeverity getSeverity() {
        return severity;
    }

    public long getTimestamp() {
        return timestamp;
    }

    public PunishmentAction getActionTaken() {
        return actionTaken;
    }

    public long getDuration() {
        return duration;
    }

    /**
     * Checks if this is a temporary punishment.
     *
     * @return true if the punishment has a finite duration
     */
    public boolean isTemporary() {
        return duration > 0 && actionTaken != PunishmentAction.BAN;
    }

    /**
     * Gets a formatted timestamp string.
     *
     * @return formatted timestamp in "yyyy-MM-dd HH:mm:ss" format
     */
    public String getFormattedTimestamp() {
        java.text.SimpleDateFormat sdf = new java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss");
        return sdf.format(new java.util.Date(timestamp));
    }

    /**
     * Builds a human-readable summary of the punishment record.
     *
     * @return summary string describing the punishment
     */
    public String buildSummary() {
        StringBuilder sb = new StringBuilder();
        sb.append("Player: ").append(playerName).append(" | ");
        sb.append("Check: ").append(checkId).append(" | ");
        sb.append("Severity: ").append(severity.getDisplayName()).append(" | ");
        sb.append("Action: ").append(actionTaken.getDisplayName()).append(" | ");
        sb.append("Timestamp: ").append(getFormattedTimestamp());
        if (duration > 0) {
            sb.append(" (").append(formatDuration(duration)).append(")");
        }
        return sb.toString();
    }

    /**
     * Formats a duration in milliseconds to a human-readable string.
     *
     * @param ms duration in milliseconds
     * @return formatted duration string (e.g., "5m 30s", "1h 2m")
     */
    private static String formatDuration(long ms) {
        long seconds = ms / 1000;
        long minutes = seconds / 60;
        long hours = minutes / 60;
        long days = hours / 24;

        if (days > 0) {
            return days + "d " + (hours % 24) + "h " + (minutes % 60) + "m";
        } else if (hours > 0) {
            return hours + "h " + (minutes % 60) + "m";
        } else if (minutes > 0) {
            return minutes + "m " + (seconds % 60) + "s";
        } else {
            return seconds + "s";
        }
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != getClass()) return false;
        PunishmentRecord that = (PunishmentRecord) o;
        return duration == that.duration
                && severity == that.severity
                && actionTaken == that.actionTaken
                && Objects.equals(playerName, that.playerName)
                && Objects.equals(checkId, that.checkId)
                && Objects.equals(detectionResult, that.detectionResult);
    }

    @Override
    public int hashCode() {
        return Objects.hash(playerName, checkId, severity, actionTaken, duration, detectionResult);
    }

    @Override
    public String toString() {
        return buildSummary();
    }
}