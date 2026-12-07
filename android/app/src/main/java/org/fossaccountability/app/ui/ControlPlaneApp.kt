package org.fossaccountability.app.ui

import android.Manifest
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Group
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.NotificationsActive
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import org.fossaccountability.app.data.NtfyClient
import org.fossaccountability.app.data.PairingPayload
import org.fossaccountability.app.model.DaemonRecentEventsResponse
import org.fossaccountability.app.model.DaemonStatusSnapshot
import org.fossaccountability.app.model.DigestMessage
import org.fossaccountability.app.model.PartnerFeed
import org.fossaccountability.app.model.StructuredDigestPayload
import org.fossaccountability.app.notifications.NotificationHelper
import org.fossaccountability.app.ui.theme.AccentBlue
import org.fossaccountability.app.ui.theme.AmberWarn
import org.fossaccountability.app.ui.theme.EmeraldOk
import org.fossaccountability.app.ui.theme.RoseAlert
import org.fossaccountability.app.ui.theme.SlateBg
import org.fossaccountability.app.ui.theme.SlateOutline
import java.text.DateFormat
import java.util.Date

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ControlPlaneApp(
    initialPairingUri: String? = null,
    vm: ControlPlaneViewModel = viewModel(),
) {
    val ui by vm.uiState.collectAsState()
    val context = LocalContext.current
    var selectedTab by remember { mutableIntStateOf(0) }
    var showAddPartnerDialog by remember { mutableStateOf(false) }
    var pendingPairing by remember { mutableStateOf<PairingPayload?>(null) }
    var hasNotifPerm by remember {
        mutableStateOf(NotificationHelper.hasNotificationPermission(context))
    }

    val notifPermLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission(),
    ) { granted ->
        hasNotifPerm = granted
    }

    fun applyPairing(raw: String) {
        val parsed = NtfyClient.parsePairingPayload(raw) ?: return
        if (parsed.isSelf) {
            vm.addOrUpdateFeed(
                name = parsed.name.ifBlank { "My Devices" },
                subscribeInput = parsed.subscribeUrl,
                e2eeKey = parsed.e2eeKey,
                token = parsed.token,
                isSelf = true,
            )
            selectedTab = 1
        } else {
            pendingPairing = parsed
            showAddPartnerDialog = true
        }
    }

    val qrLauncher = rememberLauncherForActivityResult(
        contract = ScanContract(),
    ) { result ->
        result.contents?.let { applyPairing(it) }
    }

    fun launchQrScan() {
        val opts = ScanOptions()
            .setDesiredBarcodeFormats(ScanOptions.QR_CODE)
            .setPrompt("Scan foss-accountability pairing QR code")
            .setBeepEnabled(false)
            .setOrientationLocked(false)
        qrLauncher.launch(opts)
    }

    LaunchedEffect(initialPairingUri) {
        if (!initialPairingUri.isNullOrBlank()) {
            applyPairing(initialPairingUri)
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text("FOSS Accountability", fontWeight = FontWeight.Bold)
                        Text(
                            text = when (selectedTab) {
                                0 -> "Partners"
                                1 -> "My Feed & Daemon"
                                else -> "Control Plane Settings"
                            },
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                },
                actions = {
                    IconButton(onClick = { launchQrScan() }) {
                        Icon(Icons.Default.QrCodeScanner, contentDescription = "Scan Pairing QR")
                    }
                    IconButton(onClick = { vm.refreshAll() }) {
                        Icon(Icons.Default.Refresh, contentDescription = "Refresh")
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.background,
                ),
            )
        },
        floatingActionButton = {
            if (selectedTab == 0) {
                FloatingActionButton(onClick = { showAddPartnerDialog = true }) {
                    Icon(Icons.Default.Add, contentDescription = "Add Partner")
                }
            }
        },
        bottomBar = {
            NavigationBar(containerColor = MaterialTheme.colorScheme.surface) {
                NavigationBarItem(
                    selected = selectedTab == 0,
                    onClick = { selectedTab = 0 },
                    icon = { Icon(Icons.Default.Group, contentDescription = null) },
                    label = { Text("Partners") },
                )
                NavigationBarItem(
                    selected = selectedTab == 1,
                    onClick = { selectedTab = 1 },
                    icon = { Icon(Icons.Default.Shield, contentDescription = null) },
                    label = { Text("My Feed") },
                )
                NavigationBarItem(
                    selected = selectedTab == 2,
                    onClick = { selectedTab = 2 },
                    icon = { Icon(Icons.Default.Settings, contentDescription = null) },
                    label = { Text("Settings") },
                )
            }
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
        ) {
            if (ui.isRefreshing) {
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            }

            if (!hasNotifPerm && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                PermissionCard {
                    notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                }
            }

            ui.bannerMessage?.let { msg ->
                Surface(
                    color = MaterialTheme.colorScheme.surfaceVariant,
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 6.dp),
                    shape = RoundedCornerShape(10.dp),
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = msg,
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.weight(1f),
                        )
                        TextButton(onClick = { vm.clearBanner() }) {
                            Text("OK")
                        }
                    }
                }
            }

            when (selectedTab) {
                0 -> PartnersTab(
                    partners = ui.storeState.feeds.filterNot { it.isSelf },
                    messages = ui.storeState.messages.filterNot { it.isSelf },
                    onScanQr = { launchQrScan() },
                    onRemovePartner = { vm.removeFeed(it) },
                )

                1 -> MyFeedTab(
                    selfFeed = ui.storeState.feeds.firstOrNull { it.isSelf },
                    selfMessages = ui.storeState.messages.filter { it.isSelf },
                    daemonUrl = ui.storeState.daemonUrl,
                    daemonStatus = ui.daemonStatus,
                    daemonRecent = ui.daemonRecent,
                    daemonError = ui.daemonError,
                    onFlushDaemon = { vm.flushRemoteDaemon() },
                    onOpenSettings = { selectedTab = 2 },
                )

                else -> SettingsTab(
                    selfFeed = ui.storeState.feeds.firstOrNull { it.isSelf },
                    daemonUrl = ui.storeState.daemonUrl,
                    daemonToken = ui.storeState.daemonToken,
                    notifyOnAllClear = ui.storeState.notifyOnAllClear,
                    onScanSelfQr = { launchQrScan() },
                    onSaveSelfFeed = { url, key, tok ->
                        vm.addOrUpdateFeed("My Devices", url, key, tok, isSelf = true)
                    },
                    onSaveDaemon = { url, tok -> vm.saveDaemonConfig(url, tok) },
                    onToggleAllClear = { vm.setNotifyOnAllClear(it) },
                )
            }
        }
    }

    if (showAddPartnerDialog) {
        AddPartnerDialog(
            prefill = pendingPairing,
            onScanQr = { launchQrScan() },
            onDismiss = {
                pendingPairing = null
                showAddPartnerDialog = false
            },
            onAdd = { name, url, key, token ->
                val err = vm.addOrUpdateFeed(name, url, key, token, isSelf = false)
                if (err == null) {
                    pendingPairing = null
                    showAddPartnerDialog = false
                }
                err
            },
        )
    }
}

@Composable
private fun PermissionCard(onRequest: () -> Unit) {
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 8.dp),
        border = BorderStroke(1.dp, AmberWarn.copy(alpha = 0.5f)),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
    ) {
        Row(
            modifier = Modifier.padding(12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(Icons.Default.NotificationsActive, contentDescription = null, tint = AmberWarn)
            Spacer(Modifier.width(10.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text("Enable Push Notifications", fontWeight = FontWeight.SemiBold)
                Text(
                    "Receive clean native partner alerts without keeping ntfy open.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            TextButton(onClick = onRequest) {
                Text("Enable")
            }
        }
    }
}

@Composable
private fun PartnersTab(
    partners: List<PartnerFeed>,
    messages: List<DigestMessage>,
    onScanQr: () -> Unit,
    onRemovePartner: (String) -> Unit,
) {
    if (partners.isEmpty()) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(24.dp),
            verticalArrangement = Arrangement.Center,
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Text("No Accountability Partners Yet", style = MaterialTheme.typography.titleMedium)
            Spacer(Modifier.height(8.dp))
            Text(
                "Pair in person by scanning your partner's terminal QR code (`foss-accountability pair-qr`). Your shared 256-bit E2EE key never leaves your devices.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(16.dp))
            Button(onClick = onScanQr) {
                Icon(Icons.Default.QrCodeScanner, contentDescription = null)
                Spacer(Modifier.width(8.dp))
                Text("Scan Partner QR Code")
            }
        }
        return
    }

    LazyColumn(
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        items(partners, key = { it.id }) { partner ->
            val latest = messages.firstOrNull { it.feedId == partner.id }
            PartnerCard(partner = partner, latest = latest, onRemove = { onRemovePartner(partner.id) })
        }

        if (messages.isNotEmpty()) {
            item {
                Text(
                    "Recent Partner Digests",
                    style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(top = 8.dp),
                )
            }
            items(messages.take(25), key = { it.id }) { msg ->
                DigestCard(msg)
            }
        }
    }
}

@Composable
private fun PartnerCard(
    partner: PartnerFeed,
    latest: DigestMessage?,
    onRemove: () -> Unit,
) {
    val (pillText, pillColor) = when {
        latest == null -> "Awaiting digest" to MaterialTheme.colorScheme.onSurfaceVariant
        latest.decryptionFailed -> "Key needed" to AmberWarn
        latest.isAlert -> "Review" to RoseAlert
        else -> "All clear" to EmeraldOk
    }

    Card(
        modifier = Modifier.fillMaxWidth(),
        border = BorderStroke(1.dp, SlateOutline),
    ) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(modifier = Modifier.weight(1f)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(partner.name, fontWeight = FontWeight.Bold)
                        if (partner.isEncrypted) {
                            E2eeBadge()
                        }
                    }
                    Text(
                        partner.topic,
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = FontFamily.Monospace,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                StatusPill(pillText, pillColor)
                IconButton(onClick = onRemove) {
                    Icon(
                        Icons.Default.Delete,
                        contentDescription = "Remove partner",
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            if (latest != null) {
                val summaryLine = latest.structured?.compactSummaryLine() ?: latest.title
                Text(
                    "${formatEpoch(latest.timestampEpochSec)} • $summaryLine",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

@Composable
private fun MyFeedTab(
    selfFeed: PartnerFeed?,
    selfMessages: List<DigestMessage>,
    daemonUrl: String,
    daemonStatus: DaemonStatusSnapshot?,
    daemonRecent: DaemonRecentEventsResponse?,
    daemonError: String?,
    onFlushDaemon: () -> Unit,
    onOpenSettings: () -> Unit,
) {
    LazyColumn(
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Card(
                modifier = Modifier.fillMaxWidth(),
                border = BorderStroke(1.dp, SlateOutline),
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            "Linux / Pi-hole Daemon",
                            fontWeight = FontWeight.Bold,
                            modifier = Modifier.weight(1f),
                        )
                        when {
                            daemonUrl.isBlank() -> StatusPill("Not linked", MaterialTheme.colorScheme.onSurfaceVariant)
                            daemonStatus != null -> StatusPill("Connected", EmeraldOk)
                            else -> StatusPill("Unreachable", AmberWarn)
                        }
                    }

                    if (daemonUrl.isBlank()) {
                        Text(
                            "Optionally link your Linux desktop or Pi-hole sidecar over Tailscale/LAN in Settings to inspect live status and recent metadata events.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        OutlinedButton(onClick = onOpenSettings) {
                            Text("Configure in Settings")
                        }
                    } else if (daemonStatus != null) {
                        MetricRow(
                            metrics = listOf(
                                "${daemonStatus.metrics.dnsQueriesBlocked} blocked",
                                "${daemonStatus.storage.pendingSnippets} raw snippets",
                                "${daemonStatus.storage.totalEvents} events",
                            ),
                        )
                        Text(
                            "Classifier: ${daemonStatus.classifier} • Policy: ${daemonStatus.blockedDomainsCount} blocked / ${daemonStatus.excludedDomainsCount} excluded",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Button(onClick = onFlushDaemon) {
                            Text("Flush Stage 2 & Purge Queue")
                        }
                    } else if (daemonError != null) {
                        Text(
                            daemonError,
                            style = MaterialTheme.typography.bodySmall,
                            color = AmberWarn,
                        )
                    }
                }
            }
        }

        if (daemonRecent != null && daemonRecent.events.isNotEmpty()) {
            item {
                Text(
                    "Live Local Metadata Events (${daemonRecent.pendingSnippets} raw snippets queued)",
                    style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            items(daemonRecent.events.take(10), key = { it.id }) { ev ->
                Card(modifier = Modifier.fillMaxWidth(), border = BorderStroke(1.dp, SlateOutline)) {
                    Row(
                        modifier = Modifier.padding(10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                ev.domain ?: ev.eventType,
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.bodySmall,
                            )
                            Text(
                                "${ev.source} • ${ev.action}",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
            }
        }

        item {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text(
                    if (selfFeed != null) "Posted to Your Feed" else "Your Outgoing Feed",
                    style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                if (selfFeed?.isEncrypted == true) {
                    E2eeBadge()
                }
            }
        }

        if (selfFeed == null) {
            item {
                Card(modifier = Modifier.fillMaxWidth(), border = BorderStroke(1.dp, SlateOutline)) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(
                            "Run `foss-accountability pair-qr --self` and scan it to mirror 100% of what gets posted to your accountability partner.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        OutlinedButton(onClick = onOpenSettings) {
                            Text("Link My Outgoing Topic")
                        }
                    }
                }
            }
        } else if (selfMessages.isEmpty()) {
            item {
                Text(
                    "No digests posted to your topic in the current window.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        } else {
            items(selfMessages.take(25), key = { it.id }) { msg ->
                DigestCard(msg)
            }
        }
    }
}

@Composable
private fun SettingsTab(
    selfFeed: PartnerFeed?,
    daemonUrl: String,
    daemonToken: String,
    notifyOnAllClear: Boolean,
    onScanSelfQr: () -> Unit,
    onSaveSelfFeed: (String, String, String) -> String?,
    onSaveDaemon: (String, String) -> Unit,
    onToggleAllClear: (Boolean) -> Unit,
) {
    var selfUrl by remember(selfFeed) { mutableStateOf(selfFeed?.subscribeUrl().orEmpty()) }
    var selfKey by remember(selfFeed) { mutableStateOf(selfFeed?.e2eeKey.orEmpty()) }
    var selfToken by remember(selfFeed) { mutableStateOf(selfFeed?.token.orEmpty()) }
    var selfErr by remember { mutableStateOf<String?>(null) }

    var dUrl by remember(daemonUrl) { mutableStateOf(daemonUrl) }
    var dTok by remember(daemonToken) { mutableStateOf(daemonToken) }

    LazyColumn(
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            Card(modifier = Modifier.fillMaxWidth(), border = BorderStroke(1.dp, SlateOutline)) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("My Outgoing ntfy Feed (Transparency Mirror)", fontWeight = FontWeight.Bold)
                    OutlinedTextField(
                        value = selfUrl,
                        onValueChange = { selfUrl = it },
                        label = { Text("ntfy link or topic (e.g. https://ntfy.sh/fa-...)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = selfKey,
                        onValueChange = { selfKey = it },
                        label = { Text("E2EE Symmetric Key (from QR / e2ee.key)") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = selfToken,
                        onValueChange = { selfToken = it },
                        label = { Text("ntfy Bearer Token (optional)") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    selfErr?.let { Text(it, color = RoseAlert, style = MaterialTheme.typography.bodySmall) }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(onClick = { selfErr = onSaveSelfFeed(selfUrl, selfKey, selfToken) }) {
                            Text("Save My Feed")
                        }
                        OutlinedButton(onClick = onScanSelfQr) {
                            Icon(Icons.Default.QrCodeScanner, contentDescription = null)
                            Spacer(Modifier.width(6.dp))
                            Text("Scan QR")
                        }
                    }
                }
            }
        }

        item {
            Card(modifier = Modifier.fillMaxWidth(), border = BorderStroke(1.dp, SlateOutline)) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Linux Desktop / Pi-hole Sidecar IPC", fontWeight = FontWeight.Bold)
                    OutlinedTextField(
                        value = dUrl,
                        onValueChange = { dUrl = it },
                        label = { Text("Daemon URL (e.g. http://100.x.y.z:38421)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = dTok,
                        onValueChange = { dTok = it },
                        label = { Text("IPC Bearer Token (optional)") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Button(onClick = { onSaveDaemon(dUrl, dTok) }) {
                        Text("Save Daemon Connection")
                    }
                }
            }
        }

        item {
            Card(modifier = Modifier.fillMaxWidth(), border = BorderStroke(1.dp, SlateOutline)) {
                Row(
                    modifier = Modifier.padding(14.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Notify on All-Clear Check-ins", fontWeight = FontWeight.SemiBold)
                        Text(
                            "Delivered silently in the low-priority check-in channel. Alerts always notify loudly.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Switch(checked = notifyOnAllClear, onCheckedChange = onToggleAllClear)
                }
            }
        }

        item {
            Text(
                "foss-accountability • GPL-3.0 • AES-256-GCM E2EE • No Google FCM • No screenshots",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun DigestCard(msg: DigestMessage) {
    val borderColor = when {
        msg.decryptionFailed -> AmberWarn.copy(alpha = 0.55f)
        msg.isAlert -> RoseAlert.copy(alpha = 0.55f)
        else -> SlateOutline
    }

    Card(modifier = Modifier.fillMaxWidth(), border = BorderStroke(1.dp, borderColor)) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(
                    msg.feedName,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.weight(1f),
                )
                if (msg.wasEncrypted && !msg.decryptionFailed) {
                    E2eeBadge()
                }
                val (statusLabel, statusColor) = when {
                    msg.decryptionFailed -> "Key Needed" to AmberWarn
                    msg.structured?.isTestPing == true -> "Connected" to AccentBlue
                    msg.isAlert -> "Review" to RoseAlert
                    else -> "All Clear" to EmeraldOk
                }
                StatusPill(statusLabel, statusColor)
            }

            Text(
                "${formatEpoch(msg.timestampEpochSec)} • ${msg.title}",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )

            val structured = msg.structured
            if (structured != null) {
                StructuredDigestBody(structured)
            } else {
                Text(
                    msg.body.trim(),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

@Composable
private fun StructuredDigestBody(payload: StructuredDigestPayload) {
    if (payload.isTestPing) {
        Text(
            payload.note ?: "End-to-end connection verified.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        return
    }

    MetricRow(
        metrics = listOf(
            "${payload.daemonHeartbeats} daemon",
            "${payload.extensionHeartbeats} browser",
            "${payload.pendingSnippetsRemaining} raw snippets",
        ),
    )

    if (payload.configChanges.isNotEmpty()) {
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            for (change in payload.configChanges) {
                Surface(
                    color = AmberWarn.copy(alpha = 0.12f),
                    border = BorderStroke(1.dp, AmberWarn.copy(alpha = 0.35f)),
                    shape = RoundedCornerShape(8.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        text = "Policy: ${change.summary}",
                        style = MaterialTheme.typography.bodySmall,
                        color = AmberWarn,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                    )
                }
            }
        }
    }

    if (payload.flagged.isNotEmpty()) {
        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            for (item in payload.flagged) {
                Surface(
                    color = SlateBg,
                    border = BorderStroke(1.dp, SlateOutline),
                    shape = RoundedCornerShape(8.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = item.domain,
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.bodySmall,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Text(
                                text = "${item.category} • ${item.action}",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        StatusPill("${item.count}×", RoseAlert)
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun MetricRow(metrics: List<String>) {
    FlowRow(
        horizontalArrangement = Arrangement.spacedBy(6.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        for (m in metrics) {
            Surface(
                color = SlateBg,
                border = BorderStroke(1.dp, SlateOutline),
                shape = RoundedCornerShape(6.dp),
            ) {
                Text(
                    text = m,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                )
            }
        }
    }
}

@Composable
private fun E2eeBadge() {
    Surface(
        color = EmeraldOk.copy(alpha = 0.14f),
        border = BorderStroke(1.dp, EmeraldOk.copy(alpha = 0.35f)),
        shape = RoundedCornerShape(999.dp),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(3.dp),
        ) {
            Icon(
                Icons.Default.Lock,
                contentDescription = "End-to-end encrypted",
                tint = EmeraldOk,
                modifier = Modifier.size(11.dp),
            )
            Text(
                text = "E2EE",
                color = EmeraldOk,
                style = MaterialTheme.typography.labelSmall,
                fontWeight = FontWeight.SemiBold,
            )
        }
    }
}

@Composable
private fun StatusPill(text: String, color: Color) {
    Surface(
        color = color.copy(alpha = 0.16f),
        border = BorderStroke(1.dp, color.copy(alpha = 0.4f)),
        shape = RoundedCornerShape(999.dp),
    ) {
        Text(
            text = text,
            color = color,
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.SemiBold,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
        )
    }
}

@Composable
private fun AddPartnerDialog(
    prefill: PairingPayload?,
    onScanQr: () -> Unit,
    onDismiss: () -> Unit,
    onAdd: (String, String, String, String) -> String?,
) {
    var name by remember(prefill) { mutableStateOf(prefill?.name.orEmpty()) }
    var url by remember(prefill) { mutableStateOf(prefill?.subscribeUrl.orEmpty()) }
    var e2eeKey by remember(prefill) { mutableStateOf(prefill?.e2eeKey.orEmpty()) }
    var token by remember(prefill) { mutableStateOf(prefill?.token.orEmpty()) }
    var error by remember { mutableStateOf<String?>(null) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Add Accountability Partner") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
                    onClick = onScanQr,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Icon(Icons.Default.QrCodeScanner, contentDescription = null)
                    Spacer(Modifier.width(8.dp))
                    Text("Scan Partner QR Code")
                }
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    label = { Text("Partner nickname") },
                    singleLine = true,
                )
                OutlinedTextField(
                    value = url,
                    onValueChange = { url = it },
                    label = { Text("ntfy subscribe link or topic") },
                    placeholder = { Text("https://ntfy.sh/fa-...") },
                    singleLine = true,
                )
                OutlinedTextField(
                    value = e2eeKey,
                    onValueChange = { e2eeKey = it },
                    label = { Text("E2EE Symmetric Key (auto-filled by QR)") },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                )
                OutlinedTextField(
                    value = token,
                    onValueChange = { token = it },
                    label = { Text("ntfy Bearer token (optional)") },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                )
                error?.let { Text(it, color = RoseAlert, style = MaterialTheme.typography.bodySmall) }
            }
        },
        confirmButton = {
            Button(onClick = { error = onAdd(name, url, e2eeKey, token) }) {
                Text("Add")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel")
            }
        },
    )
}

private fun formatEpoch(epochSec: Long): String {
    if (epochSec <= 0L) return ""
    return DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT)
        .format(Date(epochSec * 1000L))
}
