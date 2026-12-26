package com.mastiwul.secaudit.model

enum class Severity {
    SAFE,
    WARNING,
    CRITICAL
}

data class AuditFinding(
    val title: String,
    val detail: String,
    val severity: Severity
)

data class InstalledAppItem(
    val appName: String,
    val packageName: String,
    val versionName: String,
    val isSystemApp: Boolean
)

data class ApkAuditResult(
    val appName: String,
    val packageName: String,
    val versionName: String,
    val sha256Signature: String,
    val score: Int,
    val findings: List<AuditFinding>
)

data class OnlineAuditResult(
    val targetUrl: String,
    val httpCode: Int,
    val protocol: String,
    val tlsVersion: String,
    val certIssuer: String,
    val certExpiry: String,
    val responseTimeMs: Long,
    val score: Int,
    val findings: List<AuditFinding>
)

data class AuditHistoryItem(
    val id: String,
    val type: String, // "OFFLINE" atau "ONLINE"
    val targetName: String,
    val subtitle: String,
    val score: Int,
    val timestamp: String,
    val summary: String
)

data class ChecklistRule(
    val id: String,
    val category: String,
    val text: String,
    val checked: Boolean = false
)

data class VersionLog(
    val version: String,
    val date: String,
    val notes: String
)
