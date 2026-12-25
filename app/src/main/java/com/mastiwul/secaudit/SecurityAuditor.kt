package com.mastiwul.secaudit

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Debug
import com.mastiwul.secaudit.model.ApkAuditResult
import com.mastiwul.secaudit.model.AuditFinding
import com.mastiwul.secaudit.model.InstalledAppItem
import com.mastiwul.secaudit.model.OnlineAuditResult
import com.mastiwul.secaudit.model.Severity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import java.security.MessageDigest
import java.util.concurrent.TimeUnit

object SecurityAuditor {

    private val httpClient: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .connectTimeout(10, TimeUnit.SECONDS)
            .readTimeout(10, TimeUnit.SECONDS)
            .followRedirects(true)
            .build()
    }

    /**
     * Cek integritas dasar aplikasi SecAuditM3 sendiri (Anti-Tamper & Debugger).
     */
    fun checkSelfIntegrity(context: Context): List<AuditFinding> {
        val list = mutableListOf<AuditFinding>()
        val isDebugging = Debug.isDebuggerConnected() || Debug.waitingForDebugger()
        list.add(
            if (isDebugging) {
                AuditFinding("Debugger Terdeteksi", "Proses sedang ditempel debugger.", Severity.CRITICAL)
            } else {
                AuditFinding("Debugger Bersih", "Tidak ada debugger aktif.", Severity.SAFE)
            }
        )

        val currentSig = getSignatureSha256(context, context.packageName)
        val expected = BuildConfig.EXPECTED_SIG_SHA256.trim().uppercase()
        if (expected.isNotEmpty()) {
            val match = currentSig.replace(":", "").equals(expected.replace(":", ""), ignoreCase = true)
            list.add(
                if (match) {
                    AuditFinding("Signature Asli", "SHA-256 sertifikat cocok dengan build resmi.", Severity.SAFE)
                } else {
                    AuditFinding("Signature Tidak Cocok", "APK berpotensi telah di-repack/modifikasi.", Severity.CRITICAL)
                }
            )
        } else {
            list.add(
                AuditFinding(
                    "Signature Self-Check",
                    "SHA-256 aktif: ${currentSig.take(23)}... (set EXPECTED_SIGNATURE_SHA256 di Secrets untuk mengunci).",
                    Severity.WARNING
                )
            )
        }
        return list
    }

    /**
     * Mengambil daftar aplikasi yang terpasang (diutamakan non-system).
     */
    suspend fun getInstalledApps(context: Context, includeSystem: Boolean = false): List<InstalledAppItem> =
        withContext(Dispatchers.IO) {
            val pm = context.packageManager
            val packages = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                pm.getInstalledPackages(0)
            }

            packages.mapNotNull { pkg ->
                val appInfo = pkg.applicationInfo ?: return@mapNotNull null
                val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                if (!includeSystem && isSystem) return@mapNotNull null
                InstalledAppItem(
                    appName = appInfo.loadLabel(pm).toString(),
                    packageName = pkg.packageName,
                    versionName = pkg.versionName ?: "1.0",
                    isSystemApp = isSystem
                )
            }.sortedBy { it.appName.lowercase() }
        }

    /**
     * Audit keamanan statis APK yang terpasang di HP.
     */
    suspend fun auditPackage(context: Context, packageName: String): ApkAuditResult =
        withContext(Dispatchers.IO) {
            val pm = context.packageManager
            val flags = PackageManager.GET_ACTIVITIES or
                PackageManager.GET_SERVICES or
                PackageManager.GET_RECEIVERS or
                PackageManager.GET_PERMISSIONS

            val pkgInfo: PackageInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                val sigFlag = PackageManager.GET_SIGNING_CERTIFICATES.toLong()
                pm.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(flags.toLong() or sigFlag))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(packageName, flags or PackageManager.GET_SIGNATURES)
            }

            val appInfo = pkgInfo.applicationInfo
            val appName = appInfo?.loadLabel(pm)?.toString() ?: packageName
            val versionName = pkgInfo.versionName ?: "-"
            val appFlags = appInfo?.flags ?: 0

            val findings = mutableListOf<AuditFinding>()
            var score = 100

            // 1. Cek android:debuggable
            val isDebuggable = (appFlags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
            if (isDebuggable) {
                score -= 30
                findings.add(
                    AuditFinding(
                        "android:debuggable = true",
                        "Berbahaya di build rilis. APK mudah di-attach debugger & diinspeksi.",
                        Severity.CRITICAL
                    )
                )
            } else {
                findings.add(
                    AuditFinding(
                        "android:debuggable = false",
                        "Aman. Mode debug dimatikan.",
                        Severity.SAFE
                    )
                )
            }

            // 2. Cek android:allowBackup
            val allowBackup = (appFlags and ApplicationInfo.FLAG_ALLOW_BACKUP) != 0
            if (allowBackup) {
                score -= 15
                findings.add(
                    AuditFinding(
                        "android:allowBackup = true",
                        "Data lokal berpotensi ikut ter-backup. Disarankan false untuk data sensitif.",
                        Severity.WARNING
                    )
                )
            } else {
                findings.add(
                    AuditFinding(
                        "android:allowBackup = false",
                        "Aman. Backup data otomatis dinonaktifkan.",
                        Severity.SAFE
                    )
                )
            }

            // 3. Cek exported components
            val exportedActivities = pkgInfo.activities?.count { it.exported } ?: 0
            val exportedServices = pkgInfo.services?.count { it.exported } ?: 0
            val exportedReceivers = pkgInfo.receivers?.count { it.exported } ?: 0
            val totalExported = exportedActivities + exportedServices + exportedReceivers
            if (totalExported > 4) {
                score -= 15
                findings.add(
                    AuditFinding(
                        "Komponen Exported ($totalExported)",
                        "Activity: $exportedActivities, Service: $exportedServices, Receiver: $exportedReceivers. Pastikan semuanya memang perlu diakses app lain.",
                        Severity.WARNING
                    )
                )
            } else {
                findings.add(
                    AuditFinding(
                        "Komponen Exported ($totalExported)",
                        "Activity: $exportedActivities, Service: $exportedServices, Receiver: $exportedReceivers.",
                        Severity.SAFE
                    )
                )
            }

            // 4. Cek Permission Sensitif
            val requested = pkgInfo.requestedPermissions?.toList() ?: emptyList()
            val sensitiveList = listOf(
                "READ_SMS",
                "READ_CONTACTS",
                "RECORD_AUDIO",
                "CAMERA",
                "ACCESS_FINE_LOCATION",
                "READ_CALL_LOG",
                "WRITE_EXTERNAL_STORAGE",
                "SYSTEM_ALERT_WINDOW",
                "QUERY_ALL_PACKAGES"
            )
            val matchedSensitive = requested.filter { perm ->
                sensitiveList.any { perm.endsWith(it) }
            }.map { it.substringAfterLast('.') }.distinct()

            if (matchedSensitive.size >= 4) {
                score -= 15
                findings.add(
                    AuditFinding(
                        "Izin Sensitif (${matchedSensitive.size})",
                        matchedSensitive.joinToString(", "),
                        Severity.WARNING
                    )
                )
            } else if (matchedSensitive.isNotEmpty()) {
                findings.add(
                    AuditFinding(
                        "Izin Sensitif (${matchedSensitive.size})",
                        matchedSensitive.joinToString(", "),
                        Severity.WARNING
                    )
                )
            } else {
                findings.add(
                    AuditFinding(
                        "Izin Sensitif (0)",
                        "Tidak meminta izin berbahaya utama.",
                        Severity.SAFE
                    )
                )
            }

            // 5. SHA-256 Signature
            val sha256 = getSignatureSha256(context, packageName)
            findings.add(
                AuditFinding(
                    "Sertifikat Signing (SHA-256)",
                    sha256,
                    Severity.SAFE
                )
            )

            ApkAuditResult(
                appName = appName,
                packageName = packageName,
                versionName = versionName,
                sha256Signature = sha256,
                score = score.coerceIn(0, 100),
                findings = findings
            )
        }

    /**
     * Audit online SSL/TLS & HTTP Security Headers untuk endpoint milik sendiri.
     */
    suspend fun auditEndpoint(rawUrl: String): OnlineAuditResult = withContext(Dispatchers.IO) {
        val normalizedUrl = if (rawUrl.startsWith("http://") || rawUrl.startsWith("https://")) {
            rawUrl.trim()
        } else {
            "https://${rawUrl.trim()}"
        }

        val findings = mutableListOf<AuditFinding>()
        var score = 100

        if (normalizedUrl.startsWith("http://")) {
            score -= 35
            findings.add(
                AuditFinding(
                    "Tidak Menggunakan HTTPS",
                    "Koneksi HTTP biasa rentan disadap (MitM).",
                    Severity.CRITICAL
                )
            )
        }

        val request = Request.Builder()
            .url(normalizedUrl)
            .get()
            .header("User-Agent", "SecAuditM3/${BuildConfig.VERSION_NAME}")
            .build()

        val startTime = System.currentTimeMillis()
        try {
            httpClient.newCall(request).execute().use { response ->
                val elapsed = System.currentTimeMillis() - startTime
                val headers = response.headers

                if (normalizedUrl.startsWith("https://")) {
                    findings.add(
                        AuditFinding(
                            "HTTPS Aktif (${response.protocol})",
                            "Status HTTP ${response.code} dalam ${elapsed}ms.",
                            Severity.SAFE
                        )
                    )
                }

                // Cek Strict-Transport-Security (HSTS)
                val hsts = headers["Strict-Transport-Security"]
                if (hsts.isNullOrBlank()) {
                    score -= 15
                    findings.add(
                        AuditFinding(
                            "HSTS Tidak Ada",
                            "Header Strict-Transport-Security belum dipasang.",
                            Severity.WARNING
                        )
                    )
                } else {
                    findings.add(
                        AuditFinding("HSTS Aktif", hsts, Severity.SAFE)
                    )
                }

                // Cek Content-Security-Policy (CSP)
                val csp = headers["Content-Security-Policy"]
                if (csp.isNullOrBlank()) {
                    score -= 15
                    findings.add(
                        AuditFinding(
                            "CSP Tidak Ada",
                            "Header Content-Security-Policy belum terdeteksi.",
                            Severity.WARNING
                        )
                    )
                } else {
                    findings.add(
                        AuditFinding("CSP Aktif", csp.take(100), Severity.SAFE)
                    )
                }

                // Cek X-Content-Type-Options
                val xcto = headers["X-Content-Type-Options"]
                if (xcto.equals("nosniff", ignoreCase = true)) {
                    findings.add(
                        AuditFinding("X-Content-Type-Options: nosniff", "Melindungi dari MIME-sniffing.", Severity.SAFE)
                    )
                } else {
                    score -= 10
                    findings.add(
                        AuditFinding(
                            "X-Content-Type-Options Kurang",
                            "Disarankan set ke 'nosniff'.",
                            Severity.WARNING
                        )
                    )
                }

                // Cek X-Frame-Options
                val xfo = headers["X-Frame-Options"]
                if (xfo.isNullOrBlank()) {
                    score -= 10
                    findings.add(
                        AuditFinding(
                            "X-Frame-Options Tidak Ada",
                            "Disarankan DENY atau SAMEORIGIN untuk cegah clickjacking.",
                            Severity.WARNING
                        )
                    )
                } else {
                    findings.add(
                        AuditFinding("X-Frame-Options: $xfo", "Perlindungan clickjacking aktif.", Severity.SAFE)
                    )
                }

                OnlineAuditResult(
                    targetUrl = normalizedUrl,
                    httpCode = response.code,
                    protocol = response.protocol.toString(),
                    responseTimeMs = elapsed,
                    score = score.coerceIn(0, 100),
                    findings = findings
                )
            }
        } catch (e: Exception) {
            val elapsed = System.currentTimeMillis() - startTime
            OnlineAuditResult(
                targetUrl = normalizedUrl,
                httpCode = 0,
                protocol = "-",
                responseTimeMs = elapsed,
                score = 0,
                findings = listOf(
                    AuditFinding(
                        "Koneksi Gagal",
                        e.localizedMessage ?: "Tidak dapat terhubung ke server.",
                        Severity.CRITICAL
                    )
                )
            )
        }
    }

    private fun getSignatureSha256(context: Context, packageName: String): String {
        return try {
            val pm = context.packageManager
            val certBytes = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val info = pm.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES)
                val signingInfo = info.signingInfo ?: return "UNKNOWN"
                val sigs = if (signingInfo.hasMultipleSigners()) {
                    signingInfo.apkContentsSigners
                } else {
                    signingInfo.signingCertificateHistory
                }
                sigs.firstOrNull()?.toByteArray() ?: return "UNKNOWN"
            } else {
                @Suppress("DEPRECATION")
                val info = pm.getPackageInfo(packageName, PackageManager.GET_SIGNATURES)
                @Suppress("DEPRECATION")
                info.signatures?.firstOrNull()?.toByteArray() ?: return "UNKNOWN"
            }

            val digest = MessageDigest.getInstance("SHA-256").digest(certBytes)
            digest.joinToString(":") { "%02X".format(it) }
        } catch (e: Exception) {
            "UNAVAILABLE"
        }
    }
}
