package com.mastiwul.secaudit

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.animation.slideInVertically
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Checklist
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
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
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.mastiwul.secaudit.model.ApkAuditResult
import com.mastiwul.secaudit.model.AuditFinding
import com.mastiwul.secaudit.model.ChecklistRule
import com.mastiwul.secaudit.model.EndpointInfo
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
                SecAuditRoot()
            }
        }
    }
}

@Composable
fun SecAuditRoot() {
    val context = LocalContext.current
    var savedPin by remember { mutableStateOf(SecurityAuditor.getSavedPin(context)) }
    var isUnlocked by remember { mutableStateOf(savedPin.isNullOrEmpty()) }

    if (!isUnlocked && !savedPin.isNullOrEmpty()) {
        PinLockScreen(
            expectedPin = savedPin!!,
            onUnlocked = { isUnlocked = true }
        )
    } else {
        SecAuditApp(
            currentPin = savedPin,
            onPinUpdated = { newPin ->
                SecurityAuditor.savePin(context, newPin)
                savedPin = newPin
            }
        )
    }
}

@Composable
fun PinLockScreen(expectedPin: String, onUnlocked: () -> Unit) {
    var inputPin by remember { mutableStateOf("") }
    var errorMsg by remember { mutableStateOf<String?>(null) }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(CyberBg)
            .imePadding()
            .padding(24.dp),
        contentAlignment = Alignment.Center
    ) {
        Card(
            colors = CardDefaults.cardColors(containerColor = CyberSurface),
            shape = RoundedCornerShape(18.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier.padding(24.dp),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Box(
                    modifier = Modifier
                        .size(56.dp)
                        .clip(CircleShape)
                        .background(CyberAccent.copy(alpha = 0.15f)),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(Icons.Default.Lock, contentDescription = null, tint = CyberAccent, modifier = Modifier.size(28.dp))
                }
                Spacer(modifier = Modifier.height(14.dp))
                Text("SecAuditM3 Terkunci", fontWeight = FontWeight.Bold, fontSize = 18.sp, color = Color.White)
                Text("Masukkan PIN keamanan aplikasi", color = CyberTextDim, fontSize = 12.sp)
                Spacer(modifier = Modifier.height(16.dp))
                OutlinedTextField(
                    value = inputPin,
                    onValueChange = {
                        if (it.length <= 8 && it.all { ch -> ch.isDigit() }) {
                            inputPin = it
                            errorMsg = null
                        }
                    },
                    label = { Text("PIN (4-8 digit)", color = CyberTextDim) },
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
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
                if (errorMsg != null) {
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(errorMsg!!, color = CyberDanger, fontSize = 12.sp)
                }
                Spacer(modifier = Modifier.height(16.dp))
                Button(
                    onClick = {
                        if (inputPin == expectedPin) {
                            onUnlocked()
                        } else {
                            errorMsg = "PIN salah, silakan coba lagi."
                            inputPin = ""
                        }
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = CyberAccent, contentColor = Color(0xFF042117)),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth().height(48.dp)
                ) {
                    Text("Buka Kunci", fontWeight = FontWeight.Bold)
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SecAuditApp(
    currentPin: String?,
    onPinUpdated: (String?) -> Unit
) {
    var selectedTab by remember { mutableIntStateOf(0) }
    var showAboutDialog by remember { mutableStateOf(false) }
    var lastApkAudit by remember { mutableStateOf<ApkAuditResult?>(null) }
    val tabs = listOf("Offline", "Online", "Rule & History")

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
                },
                actions = {
                    IconButton(onClick = { showAboutDialog = true }) {
                        Icon(
                            imageVector = Icons.Default.Info,
                            contentDescription = "About & Version History",
                            tint = CyberAccent
                        )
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
                        else -> Icons.Default.Checklist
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
                .imePadding()
        ) {
            when (selectedTab) {
                0 -> OfflineAuditTab(
                    lastResult = lastApkAudit,
                    onResultReady = { lastApkAudit = it }
                )
                1 -> OnlineAuditTab()
                2 -> RulesAndHistoryTab(
                    currentPin = currentPin,
                    lastApkAudit = lastApkAudit,
                    onPinUpdated = onPinUpdated
                )
            }
        }
    }

    if (showAboutDialog) {
        AboutHistoryDialog(onDismiss = { showAboutDialog = false })
    }
}

@Composable
fun AboutHistoryDialog(onDismiss: () -> Unit) {
    val history = remember {
        listOf(
            VersionLog(
                version = "v${BuildConfig.VERSION_NAME}",
                date = "2026-12-26",
                notes = "Suggest Fix di setiap temuan, Info Domain/Endpoint lengkap (IP/DNS, Server, Cloudflare, Cipher TLS, Redirect HTTP→HTTPS, Referrer & Permissions Policy), serta sinkronisasi checklist."
            ),
            VersionLog(
                version = "v1.0.5",
                date = "2026-12-26",
                notes = "Hasil pencarian otomatis tertutup saat APK dipilih, loading scanning jelas, riwayat audit collapsible."
            ),
            VersionLog(
                version = "v1.0.4",
                date = "2026-12-25",
                notes = "Static Secret Scanner (DEX/Resource API Key & HTTP URL), Uji Ketahanan & Rate-Limit Endpoint."
            )
        )
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = CyberSurface,
        titleContentColor = Color.White,
        textContentColor = CyberTextDim,
        title = {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Default.Shield, contentDescription = null, tint = CyberAccent, modifier = Modifier.size(22.dp))
                Spacer(modifier = Modifier.width(8.dp))
                Text("About & Version History", fontWeight = FontWeight.Bold, fontSize = 17.sp)
            }
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Column {
                    Text("SecAuditM3", fontWeight = FontWeight.Bold, fontSize = 15.sp, color = CyberAccent)
                    Text("Developer: Mas Tiwul", color = Color.White, fontSize = 13.sp)
                    Text(
                        "Versi: v${BuildConfig.VERSION_NAME} (code ${BuildConfig.VERSION_CODE})",
                        color = CyberTextDim,
                        fontSize = 12.sp
                    )
                }
                Spacer(modifier = Modifier.height(2.dp))
                history.forEach { log ->
                    Card(
                        colors = CardDefaults.cardColors(containerColor = CyberCard),
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(modifier = Modifier.padding(10.dp)) {
                            Text(
                                "${log.version} • ${log.date}",
                                color = Color.White,
                                fontWeight = FontWeight.SemiBold,
                                fontSize = 12.sp
                            )
                            Spacer(modifier = Modifier.height(2.dp))
                            Text(log.notes, color = CyberTextDim, fontSize = 11.sp)
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text("Tutup", color = CyberAccent, fontWeight = FontWeight.Bold)
            }
        }
    )
}

private enum class AppFilterType(val label: String) {
    USER("User"),
    SYSTEM("Sistem"),
    ALL("Semua")
}

@Composable
fun OfflineAuditTab(
    lastResult: ApkAuditResult?,
    onResultReady: (ApkAuditResult?) -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val focusManager = LocalFocusManager.current
    val keyboardController = LocalSoftwareKeyboardController.current

    var searchQuery by remember { mutableStateOf("") }
    var filterType by remember { mutableStateOf(AppFilterType.USER) }
    var allApps by remember { mutableStateOf<List<InstalledAppItem>>(emptyList()) }
    var isScanning by remember { mutableStateOf(false) }
    var scanningTargetLabel by remember { mutableStateOf("") }
    var scanError by remember { mutableStateOf<String?>(null) }
    val selfChecks = remember { SecurityAuditor.checkSelfIntegrity(context) }

    val filePickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            keyboardController?.hide()
            focusManager.clearFocus()
            searchQuery = ""
            scope.launch {
                isScanning = true
                scanningTargetLabel = "file APK/XAPK/APKS"
                scanError = null
                onResultReady(null)
                try {
                    onResultReady(SecurityAuditor.auditArchiveUri(context, uri))
                } catch (e: Exception) {
                    scanError = e.localizedMessage ?: "Gagal memindai file."
                }
                isScanning = false
            }
        }
    }

    LaunchedEffect(Unit) {
        allApps = SecurityAuditor.getAllInstalledApps(context)
    }

    val filteredApps = remember(allApps, searchQuery, filterType) {
        if (searchQuery.isBlank()) {
            emptyList()
        } else {
            allApps.filter { app ->
                val matchFilter = when (filterType) {
                    AppFilterType.USER -> !app.isSystemApp
                    AppFilterType.SYSTEM -> app.isSystemApp
                    AppFilterType.ALL -> true
                }
                val matchQuery = app.appName.contains(searchQuery, ignoreCase = true) ||
                    app.packageName.contains(searchQuery, ignoreCase = true)
                matchFilter && matchQuery
            }
        }
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp),
        contentPadding = PaddingValues(bottom = 32.dp),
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

        item {
            Spacer(modifier = Modifier.height(4.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    "Audit APK & Secret Scanner",
                    color = Color.White,
                    fontWeight = FontWeight.Bold,
                    fontSize = 15.sp
                )
                OutlinedButton(
                    onClick = { filePickerLauncher.launch(arrayOf("*/*")) },
                    enabled = !isScanning,
                    shape = RoundedCornerShape(10.dp)
                ) {
                    Icon(Icons.Default.FolderOpen, contentDescription = null, tint = CyberAccent, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Scan File", color = CyberAccent, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                }
            }
            Text(
                "Mendukung .apk, .xapk, .apks & pemindaian hardcoded secret di dalam DEX.",
                color = CyberTextDim,
                fontSize = 11.sp
            )
            Spacer(modifier = Modifier.height(6.dp))

            OutlinedTextField(
                value = searchQuery,
                onValueChange = { searchQuery = it },
                enabled = !isScanning,
                placeholder = { Text("Ketik nama / package APK untuk mencari...", color = CyberTextDim, fontSize = 13.sp) },
                leadingIcon = { Icon(Icons.Default.Search, contentDescription = null, tint = CyberAccent) },
                trailingIcon = {
                    if (searchQuery.isNotEmpty()) {
                        IconButton(onClick = { searchQuery = "" }) {
                            Icon(Icons.Default.Close, contentDescription = "Hapus", tint = CyberTextDim)
                        }
                    }
                },
                singleLine = true,
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search),
                keyboardActions = KeyboardActions(
                    onSearch = {
                        keyboardController?.hide()
                        focusManager.clearFocus()
                    }
                ),
                shape = RoundedCornerShape(12.dp),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = CyberAccent,
                    unfocusedBorderColor = Color(0xFF28374E),
                    focusedTextColor = Color.White,
                    unfocusedTextColor = Color.White
                ),
                modifier = Modifier.fillMaxWidth()
            )

            Spacer(modifier = Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                AppFilterType.entries.forEach { type ->
                    val selected = filterType == type
                    FilterChip(
                        selected = selected,
                        onClick = { filterType = type },
                        label = { Text(type.label, fontSize = 12.sp) },
                        colors = FilterChipDefaults.filterChipColors(
                            selectedContainerColor = CyberAccent.copy(alpha = 0.2f),
                            selectedLabelColor = CyberAccent,
                            containerColor = CyberCard,
                            labelColor = CyberTextDim
                        )
                    )
                }
            }
        }

        if (isScanning) {
            item {
                Card(
                    colors = CardDefaults.cardColors(containerColor = CyberSurface),
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.padding(16.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            CircularProgressIndicator(
                                color = CyberAccent,
                                modifier = Modifier.size(22.dp),
                                strokeWidth = 2.5.dp
                            )
                            Spacer(modifier = Modifier.width(12.dp))
                            Column {
                                Text(
                                    "Sedang Memindai $scanningTargetLabel...",
                                    color = Color.White,
                                    fontWeight = FontWeight.SemiBold,
                                    fontSize = 13.sp
                                )
                                Text(
                                    "Menganalisis manifest, signature & DEX secrets",
                                    color = CyberTextDim,
                                    fontSize = 11.sp
                                )
                            }
                        }
                        Spacer(modifier = Modifier.height(10.dp))
                        LinearProgressIndicator(
                            color = CyberAccent,
                            trackColor = Color(0xFF28374E),
                            modifier = Modifier.fillMaxWidth().height(4.dp).clip(RoundedCornerShape(2.dp))
                        )
                    }
                }
            }
        }

        if (!isScanning && searchQuery.isNotBlank()) {
            if (filteredApps.isEmpty()) {
                item {
                    Text(
                        "Tidak ada aplikasi yang cocok dengan \"$searchQuery\" pada filter ${filterType.label}.",
                        color = CyberTextDim,
                        fontSize = 12.sp,
                        modifier = Modifier.padding(vertical = 8.dp)
                    )
                }
            } else {
                itemsIndexed(filteredApps) { _, app ->
                    Card(
                        colors = CardDefaults.cardColors(containerColor = CyberCard),
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                keyboardController?.hide()
                                focusManager.clearFocus()
                                searchQuery = ""
                                scope.launch {
                                    isScanning = true
                                    scanningTargetLabel = app.appName
                                    scanError = null
                                    onResultReady(null)
                                    try {
                                        onResultReady(SecurityAuditor.auditPackage(context, app.packageName))
                                    } catch (e: Exception) {
                                        scanError = e.localizedMessage ?: "Gagal memindai ${app.appName}."
                                    }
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
                                    "${app.packageName} • ${if (app.isSystemApp) "Sistem" else "User"}",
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
        }

        scanError?.let { err ->
            item {
                StaggeredFindingCard(
                    finding = AuditFinding("Gagal Memindai", err, Severity.CRITICAL),
                    index = 0
                )
            }
        }

        lastResult?.let { result ->
            item {
                ScoreHeaderCard(
                    title = result.appName,
                    subtitle = "${result.packageName} • v${result.versionName}",
                    score = result.score,
                    onCopyReport = {
                        copyTextToClipboard(context, "Audit ${result.appName}", SecurityAuditor.formatApkReport(result))
                    },
                    onShareReport = {
                        shareTextReport(context, "Laporan Audit ${result.appName}", SecurityAuditor.formatApkReport(result))
                    }
                )
            }
            itemsIndexed(result.findings) { idx, finding ->
                StaggeredFindingCard(finding = finding, index = idx)
            }
        }
    }
}

@Composable
fun OnlineAuditTab() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val focusManager = LocalFocusManager.current
    val keyboardController = LocalSoftwareKeyboardController.current

    var urlInput by remember { mutableStateOf("https://cloudflare.com") }
    var includeResilienceTest by remember { mutableStateOf(true) }
    var isChecking by remember { mutableStateOf(false) }
    var result by remember { mutableStateOf<OnlineAuditResult?>(null) }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp),
        contentPadding = PaddingValues(bottom = 32.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Spacer(modifier = Modifier.height(10.dp))
            Text(
                "Audit Domain, SSL/TLS & Endpoint",
                color = Color.White,
                fontWeight = FontWeight.Bold,
                fontSize = 16.sp
            )
            Text(
                "Info DNS/IP, Server, Redirect HTTP→HTTPS, TLS Cipher, 6 Security Headers & 4 Probe ketahanan.",
                color = CyberTextDim,
                fontSize = 12.sp
            )
            Spacer(modifier = Modifier.height(10.dp))
            OutlinedTextField(
                value = urlInput,
                onValueChange = { urlInput = it },
                label = { Text("URL Endpoint / Domain", color = CyberTextDim) },
                singleLine = true,
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
                keyboardActions = KeyboardActions(
                    onDone = {
                        keyboardController?.hide()
                        focusManager.clearFocus()
                    }
                ),
                shape = RoundedCornerShape(12.dp),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = CyberAccent,
                    unfocusedBorderColor = Color(0xFF28374E),
                    focusedTextColor = Color.White,
                    unfocusedTextColor = Color.White
                ),
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(modifier = Modifier.height(8.dp))
            Card(
                colors = CardDefaults.cardColors(containerColor = CyberCard),
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Uji Input & Rate-Limit (4 Probe)", color = Color.White, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                        Text("Kirim karakter khusus & request beruntun ke target", color = CyberTextDim, fontSize = 11.sp)
                    }
                    Switch(
                        checked = includeResilienceTest,
                        onCheckedChange = { includeResilienceTest = it },
                        colors = SwitchDefaults.colors(checkedThumbColor = Color(0xFF042117), checkedTrackColor = CyberAccent)
                    )
                }
            }
            Spacer(modifier = Modifier.height(10.dp))
            Button(
                onClick = {
                    if (urlInput.isNotBlank()) {
                        keyboardController?.hide()
                        focusManager.clearFocus()
                        scope.launch {
                            isChecking = true
                            result = SecurityAuditor.auditEndpoint(context, urlInput, includeResilienceTest)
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
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("Memeriksa Domain & Headers...", fontWeight = FontWeight.Bold)
                } else {
                    Text("Mulai Audit Online", fontWeight = FontWeight.Bold)
                }
            }
        }

        result?.let { res ->
            item {
                ScoreHeaderCard(
                    title = res.targetUrl,
                    subtitle = "HTTP ${res.httpCode} • ${res.tlsVersion} • ${res.responseTimeMs}ms",
                    score = res.score,
                    onCopyReport = {
                        copyTextToClipboard(context, "Audit Online", SecurityAuditor.formatOnlineReport(res))
                    },
                    onShareReport = {
                        shareTextReport(context, "Laporan Audit ${res.targetUrl}", SecurityAuditor.formatOnlineReport(res))
                    }
                )
            }
            item {
                EndpointInfoCard(info = res.endpointInfo, protocol = res.protocol, tlsVersion = res.tlsVersion)
            }
            itemsIndexed(res.findings) { idx, finding ->
                StaggeredFindingCard(finding = finding, index = idx)
            }
        }
    }
}

@Composable
fun EndpointInfoCard(info: EndpointInfo, protocol: String, tlsVersion: String) {
    Card(
        colors = CardDefaults.cardColors(containerColor = CyberCard),
        shape = RoundedCornerShape(14.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Default.Dns, contentDescription = null, tint = CyberAccent, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(6.dp))
                Text("Informasi Domain & Endpoint", color = CyberAccent, fontWeight = FontWeight.Bold, fontSize = 13.sp)
            }
            Spacer(modifier = Modifier.height(2.dp))
            InfoRow("Host", info.host)
            InfoRow("IP Address (DNS)", info.ipAddresses)
            InfoRow("Server", info.serverBanner)
            InfoRow("Cloudflare CDN", if (info.isCloudflare) "Terdeteksi (CF-Ray aktif)" else "Tidak terdeteksi")
            InfoRow("X-Powered-By", info.poweredBy)
            InfoRow("Content-Type", info.contentType)
            InfoRow("HTTP → HTTPS", info.httpRedirectsToHttps)
            InfoRow("Protokol / TLS", "$protocol • $tlsVersion")
            InfoRow("Cipher Suite", info.cipherSuite)
        }
    }
}

@Composable
private fun InfoRow(label: String, value: String) {
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        Text(label, color = CyberTextDim, fontSize = 11.sp, modifier = Modifier.weight(0.4f))
        Text(
            value,
            color = Color.White,
            fontSize = 11.sp,
            fontFamily = FontFamily.Monospace,
            modifier = Modifier.weight(0.6f)
        )
    }
}

@Composable
fun RulesAndHistoryTab(
    currentPin: String?,
    lastApkAudit: ApkAuditResult?,
    onPinUpdated: (String?) -> Unit
) {
    val context = LocalContext.current
    var pinInput by remember { mutableStateOf("") }
    var historyList by remember { mutableStateOf(SecurityAuditor.getAuditHistory(context)) }
    var isHistoryExpanded by remember { mutableStateOf(false) }

    val debuggableSafe = lastApkAudit?.findings?.any { it.title == "android:debuggable = false" } ?: true
    val backupSafe = lastApkAudit?.findings?.any { it.title == "android:allowBackup = false" } ?: true
    val secretClean = lastApkAudit?.findings?.any { it.title.contains("Bersih") } ?: false

    val rules = remember(currentPin, lastApkAudit) {
        mutableStateListOf(
            ChecklistRule("1", "Manifest", "android:debuggable=\"false\" di build Release", debuggableSafe),
            ChecklistRule("2", "Manifest", "android:allowBackup=\"false\"", backupSafe),
            ChecklistRule("3", "Manifest", "usesCleartextTraffic=\"false\" (wajib HTTPS)", true),
            ChecklistRule("4", "Manifest", "Komponen exported dibatasi seperlunya", false),
            ChecklistRule("5", "Repo", ".gitignore memblokir *.jks, *.keystore, local.properties, .env", true),
            ChecklistRule("6", "Kredensial", "Bebas API Key / Token Bot hardcoded (dari hasil scan)", secretClean),
            ChecklistRule("7", "Kredensial", "Keystore disimpan di GitHub Secrets", true),
            ChecklistRule("8", "Kredensial", "Scan berkala dengan Gitleaks (all repo history)", false),
            ChecklistRule("9", "Anti-RE", "Aktifkan R8 / ProGuard (isMinifyEnabled & isShrinkResources)", true),
            ChecklistRule("10", "Anti-RE", "Signature Verification (SHA-256) aktif", true),
            ChecklistRule("11", "Anti-RE", "Deteksi Debugger aktif", true),
            ChecklistRule("12", "Jaringan", "Certificate Pinning untuk API sensitif", false),
            ChecklistRule("13", "Lokal", "Enkripsi data sensitif / PIN Lock aktif", !currentPin.isNullOrEmpty()),
            ChecklistRule("14", "Rilis", "Push APK langsung ke GitHub Releases tanpa Artifact", true)
        )
    }

    val doneCount = rules.count { it.checked }
    val progress = if (rules.isNotEmpty()) doneCount.toFloat() / rules.size else 0f

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp),
        contentPadding = PaddingValues(bottom = 32.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            Spacer(modifier = Modifier.height(8.dp))
            Card(
                colors = CardDefaults.cardColors(containerColor = CyberSurface),
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(14.dp)) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { isHistoryExpanded = !isHistoryExpanded },
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Default.History, contentDescription = null, tint = CyberAccent, modifier = Modifier.size(20.dp))
                            Spacer(modifier = Modifier.width(8.dp))
                            Column {
                                Text(
                                    "Riwayat Audit (${historyList.size})",
                                    color = Color.White,
                                    fontWeight = FontWeight.Bold,
                                    fontSize = 14.sp
                                )
                                Text(
                                    if (isHistoryExpanded) "Ketuk untuk menyembunyikan log" else "Ketuk untuk melihat log tersimpan",
                                    color = CyberTextDim,
                                    fontSize = 11.sp
                                )
                            }
                        }
                        Icon(
                            imageVector = if (isHistoryExpanded) Icons.Default.ExpandLess else Icons.Default.ExpandMore,
                            contentDescription = null,
                            tint = CyberAccent
                        )
                    }

                    AnimatedVisibility(
                        visible = isHistoryExpanded,
                        enter = expandVertically() + fadeIn(),
                        exit = shrinkVertically() + fadeOut()
                    ) {
                        Column(
                            modifier = Modifier.padding(top = 12.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            if (historyList.isEmpty()) {
                                Text("Belum ada riwayat audit tersimpan.", color = CyberTextDim, fontSize = 12.sp)
                            } else {
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                                    TextButton(
                                        onClick = {
                                            SecurityAuditor.clearAuditHistory(context)
                                            historyList = emptyList()
                                            Toast.makeText(context, "Riwayat audit dihapus", Toast.LENGTH_SHORT).show()
                                        }
                                    ) {
                                        Icon(Icons.Default.DeleteSweep, contentDescription = null, tint = CyberDanger, modifier = Modifier.size(16.dp))
                                        Spacer(modifier = Modifier.width(4.dp))
                                        Text("Bersihkan Log", color = CyberDanger, fontSize = 12.sp)
                                    }
                                }
                                historyList.forEach { item ->
                                    val badgeColor = when {
                                        item.score >= 80 -> CyberAccent
                                        item.score >= 55 -> CyberWarn
                                        else -> CyberDanger
                                    }
                                    Card(
                                        colors = CardDefaults.cardColors(containerColor = CyberCard),
                                        shape = RoundedCornerShape(10.dp),
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .clickable {
                                                copyTextToClipboard(context, "Laporan ${item.targetName}", item.summary)
                                            }
                                    ) {
                                        Row(
                                            modifier = Modifier.padding(12.dp),
                                            verticalAlignment = Alignment.CenterVertically,
                                            horizontalArrangement = Arrangement.SpaceBetween
                                        ) {
                                            Column(modifier = Modifier.weight(1f)) {
                                                Text(
                                                    "[${item.type}] ${item.targetName}",
                                                    color = Color.White,
                                                    fontWeight = FontWeight.SemiBold,
                                                    fontSize = 12.sp
                                                )
                                                Text("${item.subtitle} • ${item.timestamp}", color = CyberTextDim, fontSize = 10.sp)
                                                Text("Ketuk untuk salin laporan", color = CyberAccent, fontSize = 10.sp)
                                            }
                                            Box(
                                                contentAlignment = Alignment.Center,
                                                modifier = Modifier
                                                    .size(36.dp)
                                                    .clip(CircleShape)
                                                    .background(badgeColor.copy(alpha = 0.16f))
                                            ) {
                                                Text("${item.score}", color = badgeColor, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = CyberCard),
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Text("Kunci Aplikasi (Encrypted PIN)", fontWeight = FontWeight.Bold, color = Color.White, fontSize = 14.sp)
                    Text(
                        if (currentPin.isNullOrEmpty()) "Status: Belum dipasang" else "Status: PIN Aktif (AES-256 Encrypted)",
                        color = if (currentPin.isNullOrEmpty()) CyberTextDim else CyberAccent,
                        fontSize = 12.sp
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        OutlinedTextField(
                            value = pinInput,
                            onValueChange = {
                                if (it.length <= 8 && it.all { ch -> ch.isDigit() }) pinInput = it
                            },
                            placeholder = { Text("4-8 digit PIN baru", color = CyberTextDim, fontSize = 12.sp) },
                            visualTransformation = PasswordVisualTransformation(),
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                            singleLine = true,
                            shape = RoundedCornerShape(10.dp),
                            colors = OutlinedTextFieldDefaults.colors(
                                focusedBorderColor = CyberAccent,
                                unfocusedBorderColor = Color(0xFF28374E),
                                focusedTextColor = Color.White,
                                unfocusedTextColor = Color.White
                            ),
                            modifier = Modifier.weight(1f)
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Button(
                            onClick = {
                                if (pinInput.length >= 4) {
                                    onPinUpdated(pinInput)
                                    pinInput = ""
                                    Toast.makeText(context, "PIN berhasil disimpan!", Toast.LENGTH_SHORT).show()
                                } else {
                                    Toast.makeText(context, "Minimal 4 digit angka", Toast.LENGTH_SHORT).show()
                                }
                            },
                            colors = ButtonDefaults.buttonColors(containerColor = CyberAccent, contentColor = Color(0xFF042117)),
                            shape = RoundedCornerShape(10.dp)
                        ) {
                            Text("Set", fontWeight = FontWeight.Bold)
                        }
                        if (!currentPin.isNullOrEmpty()) {
                            Spacer(modifier = Modifier.width(6.dp))
                            OutlinedButton(
                                onClick = {
                                    onPinUpdated(null)
                                    Toast.makeText(context, "PIN dinonaktifkan", Toast.LENGTH_SHORT).show()
                                },
                                shape = RoundedCornerShape(10.dp)
                            ) {
                                Text("Hapus", color = CyberDanger, fontSize = 12.sp)
                            }
                        }
                    }
                }
            }
        }

        item {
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
                            Text(
                                "$doneCount dari ${rules.size} aturan" +
                                    if (lastApkAudit != null) " • tersinkron dgn ${lastApkAudit.appName}" else "",
                                color = CyberTextDim,
                                fontSize = 11.sp
                            )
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
                                copyTextToClipboard(context, "Checklist", text)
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
    }
}

@Composable
fun ScoreHeaderCard(
    title: String,
    subtitle: String,
    score: Int,
    onCopyReport: () -> Unit,
    onShareReport: () -> Unit
) {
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
        Column(modifier = Modifier.padding(16.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
                modifier = Modifier.fillMaxWidth()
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
                    Text("$score", color = badgeColor, fontWeight = FontWeight.ExtraBold, fontSize = 18.sp)
                }
            }
            Spacer(modifier = Modifier.height(10.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Surface(
                    color = CyberCard,
                    shape = RoundedCornerShape(8.dp),
                    modifier = Modifier.clickable { onCopyReport() }
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(Icons.Default.ContentCopy, contentDescription = null, tint = CyberAccent, modifier = Modifier.size(14.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Salin Laporan", color = Color.White, fontSize = 11.sp)
                    }
                }
                Surface(
                    color = CyberCard,
                    shape = RoundedCornerShape(8.dp),
                    modifier = Modifier.clickable { onShareReport() }
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(Icons.Default.Share, contentDescription = null, tint = CyberAccent, modifier = Modifier.size(14.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Bagikan", color = Color.White, fontSize = 11.sp)
                    }
                }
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
            Column(modifier = Modifier.padding(14.dp)) {
                Row(verticalAlignment = Alignment.Top) {
                    Icon(icon, contentDescription = null, tint = color, modifier = Modifier.size(20.dp))
                    Spacer(modifier = Modifier.width(10.dp))
                    Column {
                        Text(finding.title, fontWeight = FontWeight.SemiBold, color = Color.White, fontSize = 13.sp)
                        Spacer(modifier = Modifier.height(2.dp))
                        Text(finding.detail, color = CyberTextDim, fontSize = 12.sp)
                    }
                }
                if (!finding.fixTip.isNullOrBlank()) {
                    Spacer(modifier = Modifier.height(8.dp))
                    Surface(
                        color = CyberSurface,
                        shape = RoundedCornerShape(8.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.Top
                        ) {
                            Icon(
                                Icons.Default.Build,
                                contentDescription = null,
                                tint = CyberAccent,
                                modifier = Modifier.size(14.dp).padding(top = 2.dp)
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Column {
                                Text("Cara Fix:", color = CyberAccent, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                                Text(finding.fixTip, color = Color.White, fontSize = 11.sp)
                            }
                        }
                    }
                }
            }
        }
    }
}

private fun copyTextToClipboard(context: Context, label: String, text: String) {
    val cb = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    cb.setPrimaryClip(ClipData.newPlainText(label, text))
    Toast.makeText(context, "$label disalin ke clipboard!", Toast.LENGTH_SHORT).show()
}

private fun shareTextReport(context: Context, subject: String, body: String) {
    val intent = Intent(Intent.ACTION_SEND).apply {
        type = "text/plain"
        putExtra(Intent.EXTRA_SUBJECT, subject)
        putExtra(Intent.EXTRA_TEXT, body)
    }
    context.startActivity(Intent.createChooser(intent, "Bagikan Laporan Audit"))
}
