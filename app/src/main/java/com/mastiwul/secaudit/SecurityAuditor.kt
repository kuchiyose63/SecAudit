package com.mastiwul.secaudit

import android.content.Context
import android.content.SharedPreferences
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Debug
import android.provider.OpenableColumns
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.mastiwul.secaudit.model.ApkAuditResult
import com.mastiwul.secaudit.model.AuditFinding
import com.mastiwul.secaudit.model.AuditHistoryItem
import com.mastiwul.secaudit.model.EndpointInfo
import com.mastiwul.secaudit.model.InstalledAppItem
import com.mastiwul.secaudit.model.OnlineAuditResult
import com.mastiwul.secaudit.model.Severity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.net.InetAddress
import java.net.URI
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.UUID
import java.util.concurrent.TimeUnit
import java.util.zip.ZipInputStream

object SecurityAuditor {

    private val httpClient: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .connectTimeout(10, TimeUnit.SECONDS)
            .readTimeout(10, TimeUnit.SECONDS)
            .followRedirects(true)
            .build()
    }

    private val noRedirectClient: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .connectTimeout(6, TimeUnit.SECONDS)
            .readTimeout(6, TimeUnit.SECONDS)
            .followRedirects(false)
            .followSslRedirects(false)
            .build()
    }

    fun getSecurePrefs(context: Context): SharedPreferences {
        return try {
            val masterKey = MasterKey.Builder(context)
                .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                .build()
            EncryptedSharedPreferences.create(
                context,
                "secaudit_secure_prefs",
                masterKey,
                EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
            )
        } catch (e: Exception) {
            context.getSharedPreferences("secaudit_fallback_prefs", Context.MODE_PRIVATE)
        }
    }

    fun getSavedPin(context: Context): String? {
        return getSecurePrefs(context).getString("app_pin", null)
    }

    fun savePin(context: Context, pin: String?) {
        val editor = getSecurePrefs(context).edit()
        if (pin.isNullOrBlank()) {
            editor.remove("app_pin")
        } else {
            editor.putString("app_pin", pin.trim())
        }
        editor.apply()
    }

    // ==================== AUDIT HISTORY (ENCRYPTED) ====================

    fun saveHistoryItem(context: Context, item: AuditHistoryItem) {
        val current = getAuditHistory(context).toMutableList()
        current.add(0, item)
        val trimmed = current.take(15)
        val array = JSONArray()
        trimmed.forEach {
            val obj = JSONObject().apply {
                put("id", it.id)
                put("type", it.type)
                put("targetName", it.targetName)
                put("subtitle", it.subtitle)
                put("score", it.score)
                put("timestamp", it.timestamp)
                put("summary", it.summary)
            }
            array.put(obj)
        }
        getSecurePrefs(context).edit().putString("audit_history_json", array.toString()).apply()
    }

    fun getAuditHistory(context: Context): List<AuditHistoryItem> {
        val raw = getSecurePrefs(context).getString("audit_history_json", null) ?: return emptyList()
        return try {
            val array = JSONArray(raw)
            val list = mutableListOf<AuditHistoryItem>()
            for (i in 0 until array.length()) {
                val obj = array.getJSONObject(i)
                list.add(
                    AuditHistoryItem(
                        id = obj.optString("id"),
                        type = obj.optString("type"),
                        targetName = obj.optString("targetName"),
                        subtitle = obj.optString("subtitle"),
                        score = obj.optInt("score"),
                        timestamp = obj.optString("timestamp"),
                        summary = obj.optString("summary")
                    )
                )
            }
            list
        } catch (e: Exception) {
            emptyList()
        }
    }

    fun clearAuditHistory(context: Context) {
        getSecurePrefs(context).edit().remove("audit_history_json").apply()
    }

    // ==================== SELF INTEGRITY ====================

    fun checkSelfIntegrity(context: Context): List<AuditFinding> {
        val list = mutableListOf<AuditFinding>()
        val isDebugging = Debug.isDebuggerConnected() || Debug.waitingForDebugger()
        list.add(
            if (isDebugging) {
                AuditFinding(
                    "Debugger Terdeteksi",
                    "Proses sedang ditempel debugger.",
                    Severity.CRITICAL,
                    "Tutup ADB/debugger dan pastikan build rilis menggunakan isDebuggable = false."
                )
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
                    AuditFinding(
                        "Signature Tidak Cocok",
                        "APK berpotensi telah di-repack/modifikasi.",
                        Severity.CRITICAL,
                        "Perbarui secret EXPECTED_SIGNATURE_SHA256 atau pastikan APK diinstal dari release resmi."
                    )
                }
            )
        } else {
            list.add(
                AuditFinding(
                    "Signature Self-Check",
                    "SHA-256 aktif: ${currentSig.take(23)}...",
                    Severity.WARNING,
                    "Salin SHA-256 lengkap dari hasil scan SecAuditM3 lalu simpan ke GitHub Secrets dengan nama EXPECTED_SIGNATURE_SHA256."
                )
            )
        }
        return list
    }

    // ==================== OFFLINE APK AUDIT, KOMPATIBILITAS, .SO & SECRET SCANNER ====================

    suspend fun getAllInstalledApps(context: Context): List<InstalledAppItem> =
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
                InstalledAppItem(
                    appName = appInfo.loadLabel(pm).toString(),
                    packageName = pkg.packageName,
                    versionName = pkg.versionName ?: "1.0",
                    isSystemApp = isSystem
                )
            }.sortedBy { it.appName.lowercase() }
        }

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

            val apkPath = pkgInfo.applicationInfo?.sourceDir
            val apkFile = apkPath?.let { File(it) }?.takeIf { it.exists() && it.canRead() }
            val result = evaluatePackageInfo(
                pkgInfo = pkgInfo,
                appName = pkgInfo.applicationInfo?.loadLabel(pm)?.toString() ?: packageName,
                sha256 = getSignatureSha256(context, packageName),
                apkFileForSecretScan = apkFile
            )

            saveHistoryItem(
                context,
                AuditHistoryItem(
                    id = UUID.randomUUID().toString(),
                    type = "OFFLINE",
                    targetName = result.appName,
                    subtitle = "${result.packageName} • v${result.versionName}",
                    score = result.score,
                    timestamp = nowTimestamp(),
                    summary = formatApkReport(result)
                )
            )
            result
        }

    suspend fun auditArchiveUri(context: Context, uri: Uri): ApkAuditResult =
        withContext(Dispatchers.IO) {
            val tempDir = File(context.cacheDir, "audit_tmp").apply { mkdirs() }
            val fileName = getDisplayName(context, uri) ?: "selected.apk"
            val lowerName = fileName.lowercase(Locale.ROOT)
            val copiedFile = File(tempDir, "input_pkg")

            try {
                context.contentResolver.openInputStream(uri)?.use { input ->
                    FileOutputStream(copiedFile).use { output ->
                        input.copyTo(output)
                    }
                } ?: throw IllegalStateException("Tidak dapat membaca file yang dipilih.")

                val targetApk: File = if (lowerName.endsWith(".xapk") || lowerName.endsWith(".apks") || lowerName.endsWith(".zip")) {
                    extractBaseApkFromBundle(copiedFile, tempDir)
                        ?: throw IllegalStateException("Tidak ditemukan file .apk di dalam bundel $fileName.")
                } else {
                    copiedFile
                }

                val pm = context.packageManager
                val flags = PackageManager.GET_ACTIVITIES or
                    PackageManager.GET_SERVICES or
                    PackageManager.GET_RECEIVERS or
                    PackageManager.GET_PERMISSIONS

                val pkgInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    val sigFlag = PackageManager.GET_SIGNING_CERTIFICATES.toLong()
                    pm.getPackageArchiveInfo(
                        targetApk.absolutePath,
                        PackageManager.PackageInfoFlags.of(flags.toLong() or sigFlag)
                    )
                } else {
                    @Suppress("DEPRECATION")
                    pm.getPackageArchiveInfo(targetApk.absolutePath, flags or PackageManager.GET_SIGNATURES)
                } ?: throw IllegalStateException("Gagal membaca metadata APK dari file $fileName.")

                pkgInfo.applicationInfo?.sourceDir = targetApk.absolutePath
                pkgInfo.applicationInfo?.publicSourceDir = targetApk.absolutePath

                val sha256 = extractSignatureSha256FromPackageInfo(pkgInfo)
                val label = pkgInfo.applicationInfo?.loadLabel(pm)?.toString()?.takeIf { it.isNotBlank() } ?: fileName
                val baseResult = evaluatePackageInfo(
                    pkgInfo = pkgInfo,
                    appName = label,
                    sha256 = sha256,
                    apkFileForSecretScan = targetApk
                )

                val extraFinding = AuditFinding(
                    "Sumber File",
                    "$fileName (${if (targetApk != copiedFile) "Diekstrak dari bundel" else "APK Tunggal"})",
                    Severity.SAFE
                )
                val finalResult = baseResult.copy(findings = listOf(extraFinding) + baseResult.findings)

                saveHistoryItem(
                    context,
                    AuditHistoryItem(
                        id = UUID.randomUUID().toString(),
                        type = "OFFLINE",
                        targetName = finalResult.appName,
                        subtitle = "$fileName • v${finalResult.versionName}",
                        score = finalResult.score,
                        timestamp = nowTimestamp(),
                        summary = formatApkReport(finalResult)
                    )
                )
                finalResult
            } finally {
                tempDir.deleteRecursively()
            }
        }

    private fun scanApkForSecretsAndAbi(apkFile: File): Triple<Int, List<AuditFinding>, Set<String>> {
        val secretPatterns = listOf(
            "Google API Key" to Regex("""AIza[0-9A-Za-z\-_]{35}"""),
            "Telegram Bot Token" to Regex("""\b[0-9]{8,10}:[a-zA-Z0-9_-]{35}\b"""),
            "AWS Access Key" to Regex("""AKIA[0-9A-Z]{16}"""),
            "GitHub Token" to Regex("""gh[pousr]_[A-Za-z0-9_]{36,}"""),
            "Private Key Header" to Regex("""-----BEGIN (RSA |EC |)PRIVATE KEY-----""")
        )
        val httpUrlRegex = Regex("""http://[a-zA-Z0-9.\-_:/?#\[\]@!$&'()*+,;=%]+""")
        val ignoredDomains = listOf(
            "schemas.android.com",
            "www.w3.org",
            "xmlpull.org",
            "ns.adobe.com",
            "apache.org",
            "example.com",
            "localhost",
            "127.0.0.1",
            "10.0.2.2"
        )

        val foundSecrets = mutableSetOf<String>()
        val foundHttpUrls = mutableSetOf<String>()
        val foundAbis = mutableSetOf<String>()
        val nativeLibEntries = mutableListOf<String>()
        val nativeSecretHits = mutableSetOf<String>()
        val nativeHttpHits = mutableSetOf<String>()

        try {
            ZipInputStream(apkFile.inputStream()).use { zis ->
                var entry = zis.nextEntry
                while (entry != null) {
                    val name = entry.name
                    val lower = name.lowercase(Locale.ROOT)

                    // 1. Inspeksi Native Library (.so)
                    if (!entry.isDirectory && lower.startsWith("lib/") && lower.endsWith(".so")) {
                        val parts = name.split("/")
                        val abi = parts.getOrNull(1) ?: "unknown"
                        val fileName = parts.lastOrNull() ?: name
                        foundAbis.add(abi)

                        if (entry.size in 4..12_000_000L) {
                            val bytes = zis.readBytes()
                            val isValidElf = bytes.size >= 4 &&
                                bytes[0] == 0x7F.toByte() &&
                                bytes[1] == 'E'.code.toByte() &&
                                bytes[2] == 'L'.code.toByte() &&
                                bytes[3] == 'F'.code.toByte()

                            val sizeKb = bytes.size / 1024
                            if (nativeLibEntries.size < 10) {
                                nativeLibEntries.add("$fileName ($abi, ${sizeKb}KB${if (isValidElf) ", ELF" else ""})")
                            }

                            val text = String(bytes, StandardCharsets.ISO_8859_1)
                            secretPatterns.forEach { (label, regex) ->
                                regex.find(text)?.let { match ->
                                    nativeSecretHits.add("$fileName: $label (${match.value.take(8)}****)")
                                }
                            }
                            if (nativeHttpHits.size < 4) {
                                httpUrlRegex.findAll(text).forEach { match ->
                                    val url = match.value
                                    if (ignoredDomains.none { url.contains(it, ignoreCase = true) } && url.length in 12..90) {
                                        nativeHttpHits.add("$fileName: $url")
                                    }
                                }
                            }
                        } else {
                            if (nativeLibEntries.size < 10) {
                                val sizeMb = if (entry.size > 0) "%.1fMB".format(entry.size / (1024.0 * 1024.0)) else "besar"
                                nativeLibEntries.add("$fileName ($abi, $sizeMb - string scan dilewati)")
                            }
                        }
                    }

                    // 2. Scan DEX & Resource teks
                    val isScannable = !entry.isDirectory &&
                        (lower.endsWith(".dex") || lower.endsWith(".json") || lower.endsWith(".properties") || lower.endsWith(".xml") || lower.endsWith(".js"))

                    if (isScannable && entry.size in 1..18_000_000L) {
                        val bytes = zis.readBytes()
                        val text = String(bytes, StandardCharsets.ISO_8859_1)

                        secretPatterns.forEach { (label, regex) ->
                            val match = regex.find(text)
                            if (match != null) {
                                val masked = match.value.take(8) + "****"
                                foundSecrets.add("$label ($masked)")
                            }
                        }

                        if (foundHttpUrls.size < 6) {
                            httpUrlRegex.findAll(text).forEach { match ->
                                val url = match.value
                                if (ignoredDomains.none { url.contains(it, ignoreCase = true) } && url.length in 12..90) {
                                    foundHttpUrls.add(url)
                                }
                            }
                        }
                    }
                    zis.closeEntry()
                    entry = zis.nextEntry
                }
            }
        } catch (_: Exception) {
            return Triple(
                0,
                listOf(
                    AuditFinding(
                        "Static & Native Scan",
                        "Pemindaian file DEX/.so dilewati (file dilindungi/terbatas).",
                        Severity.SAFE
                    )
                ),
                foundAbis
            )
        }

        val findings = mutableListOf<AuditFinding>()
        var deduction = 0

        // Hasil scan DEX/Resource
        when {
            foundSecrets.isNotEmpty() -> {
                deduction += 25
                val detail = "Potensi kredensial hardcoded terdeteksi: ${foundSecrets.joinToString(", ")}" +
                    if (foundHttpUrls.isNotEmpty()) " | HTTP URL: ${foundHttpUrls.take(2).joinToString(", ")}" else ""
                findings.add(
                    AuditFinding(
                        "Hardcoded Secret Terdeteksi (DEX)!",
                        detail,
                        Severity.CRITICAL,
                        "Pindahkan API Key / Token ke backend (misal Cloudflare Workers) atau GitHub Secrets, lalu rotasi token lama."
                    )
                )
            }
            foundHttpUrls.isNotEmpty() -> {
                deduction += 10
                findings.add(
                    AuditFinding(
                        "Cleartext HTTP URL (${foundHttpUrls.size})",
                        "Ditemukan URL http:// non-HTTPS: ${foundHttpUrls.take(3).joinToString(", ")}",
                        Severity.WARNING,
                        "Ubah URL menjadi https:// dan pasang android:usesCleartextTraffic=\"false\" di AndroidManifest.xml."
                    )
                )
            }
            else -> {
                findings.add(
                    AuditFinding(
                        "Static Secret Scan Bersih",
                        "Tidak ditemukan pola API Key, Token Bot, maupun URL HTTP hardcoded di DEX.",
                        Severity.SAFE
                    )
                )
            }
        }

        // Hasil inspeksi Native Library (.so)
        if (nativeLibEntries.isEmpty()) {
            findings.add(
                AuditFinding(
                    "Native Library (.so): Tidak Ada",
                    "APK ini murni Kotlin/Java tanpa binary native C/C++.",
                    Severity.SAFE
                )
            )
        } else {
            val detailText = buildString {
                append("Ditemukan di ABI ${foundAbis.sorted().joinToString(", ")}: ")
                append(nativeLibEntries.joinToString(" • "))
                if (nativeSecretHits.isNotEmpty()) {
                    append("\n⚠ Secret di .so: ${nativeSecretHits.take(3).joinToString(", ")}")
                }
                if (nativeHttpHits.isNotEmpty()) {
                    append("\n⚠ HTTP URL di .so: ${nativeHttpHits.take(2).joinToString(", ")}")
                }
            }
            when {
                nativeSecretHits.isNotEmpty() -> {
                    deduction += 25
                    findings.add(
                        AuditFinding(
                            "Native Library (.so) — Secret Terdeteksi!",
                            detailText,
                            Severity.CRITICAL,
                            "Jangan simpan API Key/Token di kode C/C++ (.so) karena tetap bisa diekstrak dengan string scanner."
                        )
                    )
                }
                nativeHttpHits.isNotEmpty() -> {
                    deduction += 10
                    findings.add(
                        AuditFinding(
                            "Native Library (.so) — Cleartext HTTP",
                            detailText,
                            Severity.WARNING,
                            "Ganti URL http:// di kode native menjadi https://."
                        )
                    )
                }
                else -> {
                    findings.add(
                        AuditFinding(
                            "Native Library (.so) Inspector (${nativeLibEntries.size})",
                            detailText,
                            Severity.SAFE
                        )
                    )
                }
            }
        }

        return Triple(deduction, findings, foundAbis)
    }

    private fun extractBaseApkFromBundle(bundleFile: File, outDir: File): File? {
        var firstApk: File? = null
        var baseApk: File? = null
        ZipInputStream(bundleFile.inputStream()).use { zis ->
            var entry = zis.nextEntry
            while (entry != null) {
                val name = entry.name.lowercase(Locale.ROOT)
                if (!entry.isDirectory && name.endsWith(".apk")) {
                    val outFile = File(outDir, File(entry.name).name)
                    FileOutputStream(outFile).use { fos ->
                        zis.copyTo(fos)
                    }
                    if (firstApk == null) firstApk = outFile
                    if (name.contains("base") || !name.contains("split_")) {
                        baseApk = outFile
                    }
                }
                zis.closeEntry()
                entry = zis.nextEntry
            }
        }
        return baseApk ?: firstApk
    }

    private fun getDisplayName(context: Context, uri: Uri): String? {
        return context.contentResolver.query(uri, null, null, null, null)?.use { cursor ->
            val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
            if (idx >= 0 && cursor.moveToFirst()) cursor.getString(idx) else null
        }
    }

    private fun evaluatePackageInfo(
        pkgInfo: PackageInfo,
        appName: String,
        sha256: String,
        apkFileForSecretScan: File?
    ): ApkAuditResult {
        val versionName = pkgInfo.versionName ?: "-"
        val appInfo = pkgInfo.applicationInfo
        val appFlags = appInfo?.flags ?: 0

        val findings = mutableListOf<AuditFinding>()
        var score = 100

        // 1. android:debuggable
        val isDebuggable = (appFlags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
        if (isDebuggable) {
            score -= 25
            findings.add(
                AuditFinding(
                    "android:debuggable = true",
                    "Berbahaya di build rilis. APK mudah di-attach debugger & diinspeksi.",
                    Severity.CRITICAL,
                    "Di app/build.gradle.kts bagian buildTypes { release { ... } }, set isDebuggable = false lalu build ulang assembleRelease."
                )
            )
        } else {
            findings.add(AuditFinding("android:debuggable = false", "Aman. Mode debug dimatikan.", Severity.SAFE))
        }

        // 2. android:allowBackup
        val allowBackup = (appFlags and ApplicationInfo.FLAG_ALLOW_BACKUP) != 0
        if (allowBackup) {
            score -= 15
            findings.add(
                AuditFinding(
                    "android:allowBackup = true",
                    "Data lokal berpotensi ikut ter-backup tanpa enkripsi tambahan.",
                    Severity.WARNING,
                    "Tambahkan android:allowBackup=\"false\" dan android:fullBackupContent=\"false\" di tag <application> pada AndroidManifest.xml."
                )
            )
        } else {
            findings.add(AuditFinding("android:allowBackup = false", "Aman. Backup data otomatis dinonaktifkan.", Severity.SAFE))
        }

        // 3. Static Secret, Cleartext HTTP & Native Library (.so) Scanner
        var detectedAbis: Set<String> = emptySet()
        if (apkFileForSecretScan != null) {
            val (deduction, scanFindings, abis) = scanApkForSecretsAndAbi(apkFileForSecretScan)
            score -= deduction
            findings.addAll(scanFindings)
            detectedAbis = abis
        }

        // 4. Kompatibilitas Perangkat (minSdk, targetSdk, Ukuran APK, ABI)
        val minSdk = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) appInfo?.minSdkVersion ?: -1 else -1
        val targetSdk = appInfo?.targetSdkVersion ?: -1
        val sizeMb = apkFileForSecretScan?.let { "%.2f MB".format(it.length() / (1024.0 * 1024.0)) } ?: "-"
        val abiText = if (detectedAbis.isEmpty()) "Universal (tanpa native lib .so)" else detectedAbis.sorted().joinToString(", ")
        findings.add(
            AuditFinding(
                "Kompatibilitas & Struktur APK",
                "minSdk: API $minSdk • targetSdk: API $targetSdk • Ukuran: $sizeMb • ABI: $abiText",
                Severity.SAFE
            )
        )

        // 5. Komponen exported
        val exportedActivities = pkgInfo.activities?.count { it.exported } ?: 0
        val exportedServices = pkgInfo.services?.count { it.exported } ?: 0
        val exportedReceivers = pkgInfo.receivers?.count { it.exported } ?: 0
        val totalExported = exportedActivities + exportedServices + exportedReceivers
        if (totalExported > 4) {
            score -= 10
            findings.add(
                AuditFinding(
                    "Komponen Exported ($totalExported)",
                    "Activity: $exportedActivities, Service: $exportedServices, Receiver: $exportedReceivers.",
                    Severity.WARNING,
                    "Set android:exported=\"false\" untuk Activity/Service/Receiver yang tidak perlu dipanggil aplikasi lain."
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

        // 6. Permission Sensitif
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
            score -= 10
            findings.add(
                AuditFinding(
                    "Izin Sensitif (${matchedSensitive.size})",
                    matchedSensitive.joinToString(", "),
                    Severity.WARNING,
                    "Hapus <uses-permission> yang tidak benar-benar dipakai di AndroidManifest.xml untuk memperkecil permukaan risiko."
                )
            )
        } else if (matchedSensitive.isNotEmpty()) {
            findings.add(
                AuditFinding(
                    "Izin Sensitif (${matchedSensitive.size})",
                    matchedSensitive.joinToString(", "),
                    Severity.WARNING,
                    "Pastikan izin ini memang dibutuhkan oleh fitur utama aplikasi."
                )
            )
        } else {
            findings.add(AuditFinding("Izin Sensitif (0)", "Tidak meminta izin berbahaya utama.", Severity.SAFE))
        }

        // 7. SHA-256 Signature
        findings.add(AuditFinding("Sertifikat Signing (SHA-256)", sha256, Severity.SAFE))

        return ApkAuditResult(
            appName = appName,
            packageName = pkgInfo.packageName ?: "-",
            versionName = versionName,
            sha256Signature = sha256,
            score = score.coerceIn(0, 100),
            findings = findings
        )
    }

    // ==================== ONLINE AUDIT, INFO ENDPOINT & RESILIENCE ====================

    suspend fun auditEndpoint(
        context: Context,
        rawUrl: String,
        runResilienceTest: Boolean = false
    ): OnlineAuditResult = withContext(Dispatchers.IO) {
        val normalizedUrl = if (rawUrl.startsWith("http://") || rawUrl.startsWith("https://")) {
            rawUrl.trim()
        } else {
            "https://${rawUrl.trim()}"
        }

        val host = try {
            URI(normalizedUrl).host ?: normalizedUrl
        } catch (_: Exception) {
            normalizedUrl
        }

        val ipAddresses = try {
            InetAddress.getAllByName(host)
                .mapNotNull { it.hostAddress }
                .distinct()
                .take(4)
                .joinToString(", ")
                .ifBlank { "-" }
        } catch (_: Exception) {
            "Gagal resolve DNS"
        }

        val redirectStatus = checkHttpToHttpsRedirect(host)

        val findings = mutableListOf<AuditFinding>()
        var score = 100

        if (normalizedUrl.startsWith("http://")) {
            score -= 35
            findings.add(
                AuditFinding(
                    "Tidak Menggunakan HTTPS",
                    "Koneksi HTTP biasa rentan disadap (MitM).",
                    Severity.CRITICAL,
                    "Aktifkan SSL/TLS (HTTPS) di server atau aktifkan Always Use HTTPS di dashboard Cloudflare."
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
                val handshake = response.handshake
                val tlsVer = handshake?.tlsVersion?.javaName ?: "None"
                val cipherSuite = handshake?.cipherSuite?.javaName ?: "-"
                val x509 = handshake?.peerCertificates?.firstOrNull() as? X509Certificate
                val issuerName = x509?.issuerX500Principal?.name
                    ?.split(",")
                    ?.firstOrNull { it.trim().startsWith("CN=") || it.trim().startsWith("O=") }
                    ?.substringAfter("=")
                    ?: "Unknown"

                val dateFormat = SimpleDateFormat("dd MMM yyyy", Locale.getDefault())
                val expiryStr = x509?.notAfter?.let { dateFormat.format(it) } ?: "-"

                val serverHeader = headers["Server"] ?: "Disembunyikan"
                val poweredBy = headers["X-Powered-By"] ?: "Disembunyikan"
                val contentType = headers["Content-Type"] ?: "-"
                val isCf = !headers["CF-Ray"].isNullOrBlank() || serverHeader.contains("cloudflare", ignoreCase = true)

                val endpointInfo = EndpointInfo(
                    host = host,
                    ipAddresses = ipAddresses,
                    serverBanner = serverHeader,
                    poweredBy = poweredBy,
                    contentType = contentType,
                    cipherSuite = cipherSuite,
                    httpRedirectsToHttps = redirectStatus,
                    isCloudflare = isCf
                )

                if (handshake != null) {
                    val daysLeft = x509?.notAfter?.let {
                        ((it.time - System.currentTimeMillis()) / (1000L * 60 * 60 * 24))
                    } ?: 999L

                    if (daysLeft < 14) {
                        score -= 20
                        findings.add(
                            AuditFinding(
                                "Sertifikat Segera Kedaluwarsa",
                                "Berlaku s/d $expiryStr ($daysLeft hari lagi) • Penerbit: $issuerName",
                                Severity.WARNING,
                                "Perpanjang sertifikat SSL/TLS sekarang (misal via Let's Encrypt / AutoSSL / Cloudflare Edge Certificate)."
                            )
                        )
                    } else {
                        findings.add(
                            AuditFinding(
                                "Sertifikat TLS Valid ($tlsVer)",
                                "Penerbit: $issuerName • Berlaku s/d $expiryStr ($daysLeft hari)",
                                Severity.SAFE
                            )
                        )
                    }
                }

                val hsts = headers["Strict-Transport-Security"]
                if (hsts.isNullOrBlank()) {
                    score -= 10
                    findings.add(
                        AuditFinding(
                            "HSTS Tidak Ada",
                            "Header Strict-Transport-Security belum dipasang.",
                            Severity.WARNING,
                            "Tambahkan header: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload"
                        )
                    )
                } else {
                    findings.add(AuditFinding("HSTS Aktif", hsts, Severity.SAFE))
                }

                val csp = headers["Content-Security-Policy"]
                if (csp.isNullOrBlank()) {
                    score -= 10
                    findings.add(
                        AuditFinding(
                            "CSP Tidak Ada",
                            "Header Content-Security-Policy belum terdeteksi.",
                            Severity.WARNING,
                            "Tambahkan header Content-Security-Policy: default-src 'self' (sesuaikan dengan resource domain yang dipakai)."
                        )
                    )
                } else {
                    findings.add(AuditFinding("CSP Aktif", csp.take(100), Severity.SAFE))
                }

                val xcto = headers["X-Content-Type-Options"]
                if (xcto.equals("nosniff", ignoreCase = true)) {
                    findings.add(AuditFinding("X-Content-Type-Options: nosniff", "Melindungi dari MIME-sniffing.", Severity.SAFE))
                } else {
                    score -= 10
                    findings.add(
                        AuditFinding(
                            "X-Content-Type-Options Kurang",
                            "Disarankan set ke 'nosniff'.",
                            Severity.WARNING,
                            "Tambahkan header: X-Content-Type-Options: nosniff"
                        )
                    )
                }

                val xfo = headers["X-Frame-Options"]
                if (xfo.isNullOrBlank()) {
                    score -= 10
                    findings.add(
                        AuditFinding(
                            "X-Frame-Options Tidak Ada",
                            "Rawan dibungkus iframe oleh situs lain (clickjacking).",
                            Severity.WARNING,
                            "Tambahkan header: X-Frame-Options: DENY (atau SAMEORIGIN)."
                        )
                    )
                } else {
                    findings.add(AuditFinding("X-Frame-Options: $xfo", "Perlindungan clickjacking aktif.", Severity.SAFE))
                }

                val refPolicy = headers["Referrer-Policy"]
                if (refPolicy.isNullOrBlank()) {
                    score -= 5
                    findings.add(
                        AuditFinding(
                            "Referrer-Policy Tidak Ada",
                            "Header pengaman kebocoran URL asal belum dipasang.",
                            Severity.WARNING,
                            "Tambahkan header: Referrer-Policy: strict-origin-when-cross-origin"
                        )
                    )
                } else {
                    findings.add(AuditFinding("Referrer-Policy: $refPolicy", "Kontrol referrer aktif.", Severity.SAFE))
                }

                val permPolicy = headers["Permissions-Policy"]
                if (permPolicy.isNullOrBlank()) {
                    score -= 5
                    findings.add(
                        AuditFinding(
                            "Permissions-Policy Tidak Ada",
                            "Pembatasan fitur browser (kamera/mikrofon/lokasi) belum diatur.",
                            Severity.WARNING,
                            "Tambahkan header: Permissions-Policy: camera=(), microphone=(), geolocation=()"
                        )
                    )
                } else {
                    findings.add(AuditFinding("Permissions-Policy Aktif", permPolicy.take(90), Severity.SAFE))
                }

                if (poweredBy != "Disembunyikan") {
                    score -= 5
                    findings.add(
                        AuditFinding(
                            "Info Stack Terbuka (X-Powered-By)",
                            "Server menampilkan: $poweredBy",
                            Severity.WARNING,
                            "Hapus header X-Powered-By di konfigurasi server/backend agar versi framework tidak mudah ditebak."
                        )
                    )
                }

                if (runResilienceTest) {
                    val (deduction, resilienceFinding) = runEndpointResilienceProbes(normalizedUrl)
                    score -= deduction
                    findings.add(resilienceFinding)
                }

                val finalResult = OnlineAuditResult(
                    targetUrl = normalizedUrl,
                    httpCode = response.code,
                    protocol = response.protocol.toString(),
                    tlsVersion = tlsVer,
                    certIssuer = issuerName,
                    certExpiry = expiryStr,
                    responseTimeMs = elapsed,
                    score = score.coerceIn(0, 100),
                    endpointInfo = endpointInfo,
                    findings = findings
                )

                saveHistoryItem(
                    context,
                    AuditHistoryItem(
                        id = UUID.randomUUID().toString(),
                        type = "ONLINE",
                        targetName = normalizedUrl,
                        subtitle = "HTTP ${response.code} • $tlsVer • $ipAddresses",
                        score = finalResult.score,
                        timestamp = nowTimestamp(),
                        summary = formatOnlineReport(finalResult)
                    )
                )
                finalResult
            }
        } catch (e: Exception) {
            val elapsed = System.currentTimeMillis() - startTime
            OnlineAuditResult(
                targetUrl = normalizedUrl,
                httpCode = 0,
                protocol = "-",
                tlsVersion = "-",
                certIssuer = "-",
                certExpiry = "-",
                responseTimeMs = elapsed,
                score = 0,
                endpointInfo = EndpointInfo(host, ipAddresses, "-", "-", "-", "-", redirectStatus, false),
                findings = listOf(
                    AuditFinding(
                        "Koneksi Gagal",
                        e.localizedMessage ?: "Tidak dapat terhubung ke server.",
                        Severity.CRITICAL,
                        "Periksa kembali penulisan domain, koneksi internet, atau pastikan server aktif."
                    )
                )
            )
        }
    }

    private fun checkHttpToHttpsRedirect(host: String): String {
        return try {
            val req = Request.Builder()
                .url("http://$host")
                .get()
                .header("User-Agent", "SecAuditM3/${BuildConfig.VERSION_NAME}")
                .build()
            noRedirectClient.newCall(req).execute().use { resp ->
                val loc = resp.header("Location") ?: ""
                if (resp.code in 301..308 && loc.startsWith("https://", ignoreCase = true)) {
                    "Ya (${resp.code} → HTTPS)"
                } else if (resp.code in 200..299) {
                    "Tidak (HTTP terbuka langsung)"
                } else {
                    "HTTP ${resp.code}"
                }
            }
        } catch (_: Exception) {
            "Tidak terjangkau / diblokir"
        }
    }

    private fun runEndpointResilienceProbes(baseUrl: String): Pair<Int, AuditFinding> {
        val separator = if (baseUrl.contains("?")) "&" else "?"
        val probes = listOf(
            "${baseUrl}${separator}secaudit_probe=empty_",
            "${baseUrl}${separator}secaudit_probe=%27%22%3C%3E%2500",
            baseUrl,
            baseUrl
        )
        val codes = mutableListOf<Int>()
        for (probeUrl in probes) {
            try {
                val req = Request.Builder()
                    .url(probeUrl)
                    .get()
                    .header("User-Agent", "SecAuditM3-Probe/${BuildConfig.VERSION_NAME}")
                    .build()
                httpClient.newCall(req).execute().use { resp ->
                    codes.add(resp.code)
                }
            } catch (_: Exception) {
                codes.add(-1)
            }
        }

        val hasServerError = codes.any { it in 500..599 }
        val hasRateLimit = codes.any { it == 429 }
        return when {
            hasServerError -> 20 to AuditFinding(
                "Uji Validasi Input: Server Error (5xx)",
                "Server mengembalikan error 500 saat menerima karakter uji (${codes.joinToString()}).",
                Severity.CRITICAL,
                "Tambahkan validasi/sanitasi query parameter dan error handling try-catch agar tidak membocorkan error 500."
            )
            hasRateLimit -> 0 to AuditFinding(
                "Uji Ketahanan & Rate-Limit: Aktif (429)",
                "Endpoint stabil dan memiliki pembatasan request (${codes.joinToString()}).",
                Severity.SAFE
            )
            else -> 0 to AuditFinding(
                "Uji Validasi Input: Stabil",
                "Tidak ada crash 500 pada uji karakter khusus (${codes.joinToString()}). Catatan: Rate-limit 429 belum terpicu pada 4 request.",
                Severity.SAFE
            )
        }
    }

    fun formatApkReport(result: ApkAuditResult): String {
        val timestamp = nowTimestamp()
        return buildString {
            appendLine("=== LAPORAN AUDIT APK (SecAuditM3) ===")
            appendLine("Waktu   : $timestamp")
            appendLine("Aplikasi: ${result.appName} (${result.packageName})")
            appendLine("Versi   : v${result.versionName}")
            appendLine("Skor    : ${result.score}/100")
            appendLine("--------------------------------------")
            result.findings.forEach {
                appendLine("[${it.severity.name}] ${it.title}")
                appendLine("  -> ${it.detail}")
                if (!it.fixTip.isNullOrBlank()) {
                    appendLine("  FIX: ${it.fixTip}")
                }
            }
        }
    }

    fun formatOnlineReport(result: OnlineAuditResult): String {
        val timestamp = nowTimestamp()
        val info = result.endpointInfo
        return buildString {
            appendLine("=== LAPORAN AUDIT ENDPOINT (SecAuditM3) ===")
            appendLine("Waktu   : $timestamp")
            appendLine("Target  : ${result.targetUrl}")
            appendLine("Host/IP : ${info.host} (${info.ipAddresses})")
            appendLine("Server  : ${info.serverBanner} | CF: ${if (info.isCloudflare) "Ya" else "Tidak"}")
            appendLine("Redirect: ${info.httpRedirectsToHttps}")
            appendLine("TLS     : ${result.tlsVersion} / ${info.cipherSuite}")
            appendLine("SSL Cert: ${result.certIssuer} (Exp: ${result.certExpiry})")
            appendLine("Status  : HTTP ${result.httpCode} (${result.protocol}) • ${result.responseTimeMs}ms")
            appendLine("Skor    : ${result.score}/100")
            appendLine("-------------------------------------------")
            result.findings.forEach {
                appendLine("[${it.severity.name}] ${it.title}")
                appendLine("  -> ${it.detail}")
                if (!it.fixTip.isNullOrBlank()) {
                    appendLine("  FIX: ${it.fixTip}")
                }
            }
        }
    }

    private fun nowTimestamp(): String {
        return SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.getDefault()).format(Date())
    }

    private fun getSignatureSha256(context: Context, packageName: String): String {
        return try {
            val pm = context.packageManager
            val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                pm.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES)
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(packageName, PackageManager.GET_SIGNATURES)
            }
            extractSignatureSha256FromPackageInfo(info)
        } catch (e: Exception) {
            "UNAVAILABLE"
        }
    }

    private fun extractSignatureSha256FromPackageInfo(info: PackageInfo): String {
        return try {
            val certBytes = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val signingInfo = info.signingInfo ?: return "UNKNOWN"
                val sigs = if (signingInfo.hasMultipleSigners()) {
                    signingInfo.apkContentsSigners
                } else {
                    signingInfo.signingCertificateHistory
                }
                sigs.firstOrNull()?.toByteArray() ?: return "UNKNOWN"
            } else {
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
