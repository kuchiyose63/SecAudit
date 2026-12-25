package com.mastiwul.secaudit

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.slideInVertically
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.mastiwul.secaudit.model.ApkAuditResult
import com.mastiwul.secaudit.model.AuditFinding
import com.mastiwul.secaudit.model.ChecklistRule
import com.mastiwul.secaudit.model.InstalledAppItem
import com.mastiwul.secaudit.model.OnlineAuditResult
import com.mastiwul.secaudit.model.Severity
import com.mastiwul.secaudit.model.VersionLog
import kotlinx.coroutines.launch

private val CyberBg = Color(0xFF090D16)
private val CyberSurface = Color(0xFF111C2D)
private val CyberCard = Color(0xFF162235)
private val CyberAccent = Color(0xFF00E5A0)
private val CyberWarn = Color(0xFFFFB74D)
private val CyberDanger = Color(0xFFFF5252)
private val CyberTextDim = Color(0xFF94A3B8)

private val CyberColorScheme = darkColorScheme(
    primary = CyberAccent,
    background = CyberBg,
    surface = CyberSurface,
    onPrimary = Color(0xFF042117),
    onBackground = Color.White,
    onSurface = Color.White
)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme(colorScheme = CyberColorScheme) {
                SecAuditApp()
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SecAuditApp() {
    var selectedTab by remember { mutableIntStateOf(0) }
    val tabs = listOf("Offline", "Online", "Rule & About")

    Scaffold(
        containerColor = CyberBg,
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(containerColor = CyberSurface),
                title = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            imageVector = Icons.Default.Shield,
                            contentDescription = null,
                            tint = CyberAccent,
                            modifier = Modifier.size(24.dp)
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Column {
                            Text(
                                text = "SecAuditM3",
                                fontWeight = FontWeight.Bold,
                                fontSize = 18.sp,
                                color = Color.White
                            )
                            Text(
                                text = "v${BuildConfig.VERSION_NAME} • Dev Mas Tiwul",
                                fontSize = 11.sp,
                                color = CyberTextDim
                            )
                        }
                    }
                }
            )
        },
        bottomBar = {
            NavigationBar(containerColor = CyberSurface) {
                tabs.forEachIndexed { index, label ->
                    val icon = when (index) {
                        0 -> Icons.Default.Security
                        1 -> Icons.Default.Language
                        else -> Icons.Default.Info
                    }
                    NavigationBarItem(
                        selected = selectedTab == index,
                        onClick = { selectedTab = index },
                        icon = { Icon(icon, contentDescription = label) },
                        label = { Text(label, fontSize = 12.sp) },
                        colors = NavigationBarItemDefaults.colors(
                            selectedIconColor = CyberAccent,
                            selectedTextColor = CyberAccent,
                            indicatorColor = CyberAccent.copy(alpha = 0.15f),
                            unselectedIconColor = CyberTextDim,
                            unselectedTextColor = CyberTextDim
                        )
                    )
                }
            }
        }
    ) { padding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
        ) {
            when (selectedTab) {
                0 -> OfflineAuditTab()
                1 -> OnlineAuditTab()
                2 -> RulesAndAboutTab()
            }
        }
    }
}

@Composable
fun OfflineAuditTab() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var searchQuery by remember { mutableStateOf("") }
    var installedApps by remember { mutableStateOf<List<InstalledAppItem>>(emptyList()) }
    var isLoadingApps by remember { mutableStateOf(true) }
    var isScanning by remember { mutableStateOf(false) }
    var auditResult by remember { mutableStateOf<ApkAuditResult?>(null) }
    val selfChecks = remember { SecurityAuditor.checkSelfIntegrity(context) }

    LaunchedEffect(Unit) {
        installedApps = SecurityAuditor.getInstalledApps(context)
        isLoadingApps = false
    }

    val filteredApps = installedApps.filter {
        it.appName.contains(searchQuery, ignoreCase = true) ||
            it.packageName.contains(searchQuery, ignoreCase = true)
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                "Self-Integrity Check (SecAuditM3)",
                color = CyberAccent,
                fontWeight = FontWeight.SemiBold,
                fontSize = 13.sp
            )
        }

        itemsIndexed(selfChecks) { index, finding ->
            StaggeredFindingCard(finding = finding, index = index)
        }

        if (isScanning) {
            item {
                Card(
                    colors = CardDefaults.cardColors(containerColor = CyberCard),
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier.padding(16.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        CircularProgressIndicator(
                            color = CyberAccent,
                            modifier = Modifier.size(22.dp),
                            strokeWidth = 2.5.dp
                        )
                        Spacer(modifier = Modifier.width(12.dp))
                        Text("Menganalisis manifest & signature APK...", color = Color.White)
                    }
                }
            }
        }

        auditResult?.let { result ->
            item {
                ScoreHeaderCard(
                    title = result.appName,
                    subtitle = "${result.packageName} • v${result.versionName}",
                    score = result.score
                )
            }
            itemsIndexed(result.findings) { idx, finding ->
                StaggeredFindingCard(finding = finding, index = idx)
            }
        }

        item {
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                "Pilih APK untuk Diaudit (${filteredApps.size})",
                color = Color.White,
                fontWeight = FontWeight.Bold,
                fontSize = 15.sp
            )
            Spacer(modifier = Modifier.height(6.dp))
            OutlinedTextField(
                value = searchQuery,
                onValueChange = { searchQuery = it },
                placeholder = { Text("Cari nama atau package APK...", color = CyberTextDim) },
                leadingIcon = { Icon(Icons.Default.Search, contentDescription = null, tint = CyberAccent) },
                singleLine = true,
                shape = RoundedCornerShape(12.dp),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = CyberAccent,
                    unfocusedBorderColor = Color(0xFF28374E),
                    focusedTextColor = Color.White,
                    unfocusedTextColor = Color.White
                ),
                modifier = Modifier.fillMaxWidth()
            )
        }

        if (isLoadingApps) {
            item {
                Box(modifier = Modifier.fillMaxWidth().padding(24.dp), contentAlignment = Alignment.Center) {
                    CircularProgressIndicator(color = CyberAccent)
                }
            }
        } else {
            itemsIndexed(filteredApps) { _, app ->
                Card(
                    colors = CardDefaults.cardColors(containerColor = CyberCard),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable {
                            scope.launch {
                                isScanning = true
                                auditResult = SecurityAuditor.auditPackage(context, app.packageName)
                                isScanning = false
                            }
                        }
                ) {
                    Row(
                        modifier = Modifier.padding(14.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(app.appName, fontWeight = FontWeight.SemiBold, color = Color.White)
                            Text(
                                app.packageName,
                                fontSize = 11.sp,
                                color = CyberTextDim,
                                fontFamily = FontFamily.Monospace
                            )
                        }
                        Text(
                            "Scan",
                            color = CyberAccent,
                            fontWeight = FontWeight.Bold,
                            fontSize = 12.sp,
                            modifier = Modifier
                                .clip(RoundedCornerShape(8.dp))
                                .background(CyberAccent.copy(alpha = 0.14f))
                                .padding(horizontal = 10.dp, vertical = 6.dp)
                        )
                    }
                }
            }
        }

        item { Spacer(modifier = Modifier.height(16.dp)) }
    }
}

@Composable
fun OnlineAuditTab() {
    val scope = rememberCoroutineScope()
    var urlInput by remember { mutableStateOf("https://cloudflare.com") }
    var isChecking by remember { mutableStateOf(false) }
    var result by remember { mutableStateOf<OnlineAuditResult?>(null) }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Spacer(modifier = Modifier.height(10.dp))
            Text(
                "Audit SSL/TLS & Security Headers",
                color = Color.White,
                fontWeight = FontWeight.Bold,
                fontSize = 16.sp
            )
            Text(
                "Uji endpoint/domain milik sendiri (Cloudflare Workers, API, atau web).",
                color = CyberTextDim,
                fontSize = 12.sp
            )
            Spacer(modifier = Modifier.height(10.dp))
            OutlinedTextField(
                value = urlInput,
                onValueChange = { urlInput = it },
                label = { Text("URL Endpoint / Domain", color = CyberTextDim) },
                singleLine = true,
                shape = RoundedCornerShape(12.dp),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = CyberAccent,
                    unfocusedBorderColor = Color(0xFF28374E),
                    focusedTextColor = Color.White,
                    unfocusedTextColor = Color.White
                ),
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(modifier = Modifier.height(10.dp))
            Button(
                onClick = {
                    if (urlInput.isNotBlank()) {
                        scope.launch {
                            isChecking = true
                            result = SecurityAuditor.auditEndpoint(urlInput)
                            isChecking = false
                        }
                    }
                },
                enabled = !isChecking,
                colors = ButtonDefaults.buttonColors(containerColor = CyberAccent, contentColor = Color(0xFF042117)),
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth().height(48.dp)
            ) {
                if (isChecking) {
                    CircularProgressIndicator(
                        color = Color(0xFF042117),
                        modifier = Modifier.size(20.dp),
                        strokeWidth = 2.dp
                    )
                } else {
                    Text("Mulai Audit Online", fontWeight = FontWeight.Bold)
                }
            }
        }

        result?.let { res ->
            item {
                ScoreHeaderCard(
                    title = res.targetUrl,
                    subtitle = "HTTP ${res.httpCode} • ${res.protocol} • ${res.responseTimeMs}ms",
                    score = res.score
                )
            }
            itemsIndexed(res.findings) { idx, finding ->
                StaggeredFindingCard(finding = finding, index = idx)
            }
        }

        item { Spacer(modifier = Modifier.height(16.dp)) }
    }
}

@Composable
fun RulesAndAboutTab() {
    val context = LocalContext.current
    val rules = remember {
        mutableStateListOf(
            ChecklistRule("1", "Manifest", "android:debuggable=\"false\" di build Release", true),
            ChecklistRule("2", "Manifest", "android:allowBackup=\"false\"", true),
            ChecklistRule("3", "Manifest", "usesCleartextTraffic=\"false\" (wajib HTTPS)", true),
            ChecklistRule("4", "Manifest", "Komponen exported dibatasi seperlunya"),
            ChecklistRule("5", "Repo", ".gitignore memblokir *.jks, *.keystore, local.properties, .env", true),
            ChecklistRule("6", "Kredensial", "Tidak ada API Key / Token Bot hardcoded di Kotlin/Dart"),
            ChecklistRule("7", "Kredensial", "Keystore disimpan di GitHub Secrets", true),
            ChecklistRule("8", "Kredensial", "Scan berkala dengan Gitleaks (all repo history)"),
            ChecklistRule("9", "Anti-RE", "Aktifkan R8 / ProGuard (isMinifyEnabled & isShrinkResources)", true),
            ChecklistRule("10", "Anti-RE", "Signature Verification (SHA-256) aktif", true),
            ChecklistRule("11", "Anti-RE", "Deteksi Debugger aktif", true),
            ChecklistRule("12", "Jaringan", "Certificate Pinning untuk API sensitif"),
            ChecklistRule("13", "Rilis", "Push APK langsung ke GitHub Releases tanpa Artifact", true)
        )
    }

    val history = remember {
        listOf(
            VersionLog(
                version = "v${BuildConfig.VERSION_NAME}",
                date = "2026-12-25",
                notes = "Rilis awal SecAuditM3: Audit APK Offline, SSL/Headers Online, Self-Integrity, dan Checklist Anti-RE."
            )
        )
    }

    val doneCount = rules.count { it.checked }
    val progress = if (rules.isNotEmpty()) doneCount.toFloat() / rules.size else 0f

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            Spacer(modifier = Modifier.height(8.dp))
            Card(
                colors = CardDefaults.cardColors(containerColor = CyberCard),
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column {
                            Text("Checklist Keamanan APK", fontWeight = FontWeight.Bold, color = Color.White)
                            Text("$doneCount dari ${rules.size} aturan terpenuhi", color = CyberTextDim, fontSize = 12.sp)
                        }
                        Surface(
                            color = CyberAccent.copy(alpha = 0.16f),
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.clickable {
                                val text = buildString {
                                    appendLine("=== CHECKLIST KEAMANAN & ANTI-RE APK ===")
                                    rules.forEach {
                                        val mark = if (it.checked) "[x]" else "[ ]"
                                        appendLine("$mark [${it.category}] ${it.text}")
                                    }
                                }
                                val cb = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                cb.setPrimaryClip(ClipData.newPlainText("Checklist", text))
                                Toast.makeText(context, "Checklist disalin!", Toast.LENGTH_SHORT).show()
                            }
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Icon(Icons.Default.ContentCopy, contentDescription = null, tint = CyberAccent, modifier = Modifier.size(16.dp))
                                Spacer(modifier = Modifier.width(6.dp))
                                Text("Copy", color = CyberAccent, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                            }
                        }
                    }
                    Spacer(modifier = Modifier.height(10.dp))
                    LinearProgressIndicator(
                        progress = { progress },
                        color = CyberAccent,
                        trackColor = Color(0xFF28374E),
                        modifier = Modifier.fillMaxWidth().height(8.dp).clip(RoundedCornerShape(4.dp))
                    )
                }
            }
        }

        itemsIndexed(rules) { idx, rule ->
            Card(
                colors = CardDefaults.cardColors(containerColor = CyberCard),
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { rules[idx] = rule.copy(checked = !rule.checked) }
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Checkbox(
                        checked = rule.checked,
                        onCheckedChange = { rules[idx] = rule.copy(checked = it) },
                        colors = CheckboxDefaults.colors(checkedColor = CyberAccent, checkmarkColor = Color(0xFF042117))
                    )
                    Column {
                        Text(rule.category, fontSize = 10.sp, color = CyberAccent, fontWeight = FontWeight.Bold)
                        Text(rule.text, fontSize = 13.sp, color = Color.White)
                    }
                }
            }
        }

        item {
            Spacer(modifier = Modifier.height(8.dp))
            Text("About & Version History", color = Color.White, fontWeight = FontWeight.Bold, fontSize = 15.sp)
        }

        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = CyberCard),
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Text("SecAuditM3", fontWeight = FontWeight.Bold, fontSize = 16.sp, color = CyberAccent)
                    Text("Developer: Mas Tiwul", color = Color.White, fontSize = 13.sp)
                    Text(
                        "Versi: v${BuildConfig.VERSION_NAME} (code ${BuildConfig.VERSION_CODE})",
                        color = CyberTextDim,
                        fontSize = 12.sp
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                    history.forEach { log ->
                        Text("${log.version} (${log.date})", color = Color.White, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                        Text(log.notes, color = CyberTextDim, fontSize = 12.sp)
                    }
                }
            }
        }

        item { Spacer(modifier = Modifier.height(16.dp)) }
    }
}

@Composable
fun ScoreHeaderCard(title: String, subtitle: String, score: Int) {
    val badgeColor = when {
        score >= 80 -> CyberAccent
        score >= 55 -> CyberWarn
        else -> CyberDanger
    }

    Card(
        colors = CardDefaults.cardColors(containerColor = CyberSurface),
        shape = RoundedCornerShape(14.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier.padding(16.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(title, fontWeight = FontWeight.Bold, color = Color.White, fontSize = 15.sp)
                Text(subtitle, color = CyberTextDim, fontSize = 11.sp)
            }
            Box(
                contentAlignment = Alignment.Center,
                modifier = Modifier
                    .size(54.dp)
                    .clip(CircleShape)
                    .background(badgeColor.copy(alpha = 0.16f))
            ) {
                Text(
                    "$score",
                    color = badgeColor,
                    fontWeight = FontWeight.ExtraBold,
                    fontSize = 18.sp
                )
            }
        }
    }
}

@Composable
fun StaggeredFindingCard(finding: AuditFinding, index: Int) {
    var visible by remember { mutableStateOf(false) }
    LaunchedEffect(finding) {
        visible = true
    }

    val color = when (finding.severity) {
        Severity.SAFE -> CyberAccent
        Severity.WARNING -> CyberWarn
        Severity.CRITICAL -> CyberDanger
    }
    val icon = when (finding.severity) {
        Severity.SAFE -> Icons.Default.CheckCircle
        Severity.WARNING, Severity.CRITICAL -> Icons.Default.Warning
    }

    AnimatedVisibility(
        visible = visible,
        enter = fadeIn(animationSpec = tween(durationMillis = 250, delayMillis = (index * 45).coerceAtMost(350))) +
            slideInVertically(
                initialOffsetY = { 20 },
                animationSpec = tween(durationMillis = 250, delayMillis = (index * 45).coerceAtMost(350))
            )
    ) {
        Card(
            colors = CardDefaults.cardColors(containerColor = CyberCard),
            shape = RoundedCornerShape(12.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            Row(
                modifier = Modifier.padding(14.dp),
                verticalAlignment = Alignment.Top
            ) {
                Icon(icon, contentDescription = null, tint = color, modifier = Modifier.size(20.dp))
                Spacer(modifier = Modifier.width(10.dp))
                Column {
                    Text(finding.title, fontWeight = FontWeight.SemiBold, color = Color.White, fontSize = 13.sp)
                    Spacer(modifier = Modifier.height(2.dp))
                    Text(finding.detail, color = CyberTextDim, fontSize = 12.sp)
                }
            }
        }
    }
}
