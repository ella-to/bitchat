# Android guide

## 1. Build the AAR

```sh
go install golang.org/x/mobile/cmd/gomobile@latest golang.org/x/mobile/cmd/gobind@latest
gomobile init
go get golang.org/x/mobile/bind

make aar                      # -> bin/bitchat.aar (arm64, armv7, x86, x86_64)
```

## 2. Add to your app

```
app/libs/bitchat.aar
app/src/main/java/to/ella/bitchat/BitchatBleDriver.kt   <- copy from this folder
```

```kotlin
// app/build.gradle.kts
android { defaultConfig { minSdk = 26 } }
dependencies { implementation(files("libs/bitchat.aar")) }
```

## 3. Manifest

```xml
<uses-feature android:name="android.hardware.bluetooth_le" android:required="true" />

<!-- Android 12+ -->
<uses-permission android:name="android.permission.BLUETOOTH_SCAN"
    android:usesPermissionFlags="neverForLocation" />
<uses-permission android:name="android.permission.BLUETOOTH_CONNECT" />
<uses-permission android:name="android.permission.BLUETOOTH_ADVERTISE" />

<!-- Android 11 and below -->
<uses-permission android:name="android.permission.BLUETOOTH" android:maxSdkVersion="30" />
<uses-permission android:name="android.permission.BLUETOOTH_ADMIN" android:maxSdkVersion="30" />
<uses-permission android:name="android.permission.ACCESS_FINE_LOCATION" android:maxSdkVersion="30" />

<!-- keep the mesh alive in the background -->
<uses-permission android:name="android.permission.FOREGROUND_SERVICE" />
<uses-permission android:name="android.permission.FOREGROUND_SERVICE_CONNECTED_DEVICE" />
<uses-permission android:name="android.permission.POST_NOTIFICATIONS" />

<application>
    <service android:name=".MeshService"
        android:exported="false"
        android:foregroundServiceType="connectedDevice" />
</application>
```

## 4. Ask for permissions

```kotlin
val blePermissions =
    if (Build.VERSION.SDK_INT >= 31) arrayOf(
        Manifest.permission.BLUETOOTH_SCAN,
        Manifest.permission.BLUETOOTH_CONNECT,
        Manifest.permission.BLUETOOTH_ADVERTISE,
    ) else arrayOf(Manifest.permission.ACCESS_FINE_LOCATION)

class MainActivity : ComponentActivity() {
    private val ask = registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { granted ->
        if (granted.values.all { it }) {
            ContextCompat.startForegroundService(this, Intent(this, MeshService::class.java))
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        ask.launch(blePermissions)
    }
}
```

## 5. Keep the identity (Android Keystore)

```kotlin
object SeedStore {
    private const val ALIAS = "bitchat-seed-key"

    private fun key(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
            init(
                KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .build()
            )
            generateKey()
        }
    }

    fun load(ctx: Context): ByteArray {
        val file = File(ctx.filesDir, "bitchat.seed")
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        if (file.exists()) {
            val b = file.readBytes()                       // [12-byte IV][ciphertext]
            cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, b, 0, 12))
            return cipher.doFinal(b, 12, b.size - 12)
        }
        val seed = Mobile.newIdentitySeed()
        cipher.init(Cipher.ENCRYPT_MODE, key())
        file.writeBytes(cipher.iv + cipher.doFinal(seed))
        return seed
    }
}
```

## 6. Save and restore state

The library keeps keys in memory. If the app is killed without saving them,
messages sent to you while it was closed cannot be read. `contacts` and
`groups` hold secret keys, so encrypt them like the seed.

```kotlin
object StateStore {
    private const val ALIAS = "bitchat-state-key"

    private fun key(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
            init(
                KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .build()
            )
            generateKey()
        }
    }

    fun load(ctx: Context, name: String): ByteArray? {
        val file = File(ctx.filesDir, "bitchat.$name")
        if (!file.exists()) return null
        val b = file.readBytes()                           // [12-byte IV][ciphertext]
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, b, 0, 12))
        return cipher.doFinal(b, 12, b.size - 12)
    }

    @Synchronized
    fun save(ctx: Context, name: String, data: ByteArray?) {
        if (data == null) return
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key())
        val tmp = File(ctx.filesDir, "bitchat.$name.tmp")
        tmp.writeBytes(cipher.iv + cipher.doFinal(data))
        tmp.renameTo(File(ctx.filesDir, "bitchat.$name"))  // never leave a half-written file
    }
}
```

| file | save when |
|---|---|
| `contacts` | `StateListener.onContactsChanged()`, and when the service stops |
| `groups` | `Listener.onGroupEvent(...)`, and when the service stops |
| `replay` | when the service stops (and now and then while running) |

## 7. Run the node in a foreground service

```kotlin
import mobile.Listener
import mobile.Mobile
import mobile.Node
import mobile.Options
import mobile.StateListener
import to.ella.bitchat.BitchatBleDriver

class MeshService : Service() {
    lateinit var node: Node

    override fun onCreate() {
        super.onCreate()
        startForeground(1, notification())

        val opts = Options().apply {
            nickname = "ali"
            rejectUnsigned = true                 // no unsigned messages under someone's name
            requireOfflineForwardSecrecy = true   // offline messages only under ratcheting keys
            privacy = false                       // true: rotating addresses, contacts only
        }
        node = Mobile.newNodeWithOptions(SeedStore.load(this), opts)

        // Restore BEFORE start.
        StateStore.load(this, "contacts")?.let { node.importContacts(it) }
        StateStore.load(this, "groups")?.let { node.importGroups(it) }
        StateStore.load(this, "replay")?.let { node.importReplayState(it) }

        // Save the moment a key changes (called on a Go thread).
        node.setStateListener(object : StateListener {
            override fun onContactsChanged() = StateStore.save(this@MeshService, "contacts", node.exportContacts())
        })
        MeshListener.onGroupsChanged = { StateStore.save(this, "groups", node.exportGroups()) }

        node.useDriver(BitchatBleDriver(this))
        node.useRelay("wss://relay.example/ws")   // optional: internet bridge
        node.start(MeshListener)
    }

    private fun saveAll() {
        StateStore.save(this, "contacts", node.exportContacts())
        StateStore.save(this, "groups", node.exportGroups())
        StateStore.save(this, "replay", node.exportReplayState())
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        saveAll()                       // the user swiped the app away
        super.onTaskRemoved(rootIntent)
    }

    override fun onDestroy() {
        saveAll()
        node.stop()                     // sends a signed "leave"
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun notification(): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel("mesh", "Mesh", NotificationManager.IMPORTANCE_LOW))
        return Notification.Builder(this, "mesh")
            .setContentTitle("bitchat mesh running")
            .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
            .build()
    }
}
```

## 8. Listen

Callbacks arrive on a Go thread, so post them to your UI.

```kotlin
object MeshListener : Listener {
    val messages = MutableStateFlow<List<String>>(emptyList())
    var onGroupsChanged: () -> Unit = {}

    override fun onPublicMessage(messageID: String, peerID: String, nickname: String, text: String, timestampMs: Long, verified: Boolean) {
        messages.update { it + "<$nickname> $text" }
    }
    override fun onPrivateMessage(messageID: String, peerID: String, nickname: String, text: String, timestampMs: Long) {
        messages.update { it + "[private] <$nickname> $text" }
    }
    override fun onPeerJoined(peerID: String, nickname: String, fingerprint: String) {}
    override fun onPeerLeft(peerID: String, nickname: String) {}
    override fun onDelivered(peerID: String, messageID: String) {}
    override fun onReadReceipt(peerID: String, messageID: String) {}
    override fun onSessionEstablished(peerID: String, fingerprint: String) {}
    override fun onFile(peerID: String, nickname: String, fileID: String, name: String, mime: String, data: ByteArray, isPrivate: Boolean) {}
    override fun onData(peerID: String, data: ByteArray) {}
    override fun onSendFailed(peerID: String, messageID: String, reason: String) {}
    override fun onLink(transport: String, link: String, up: Boolean) {}
    override fun onChannelMessage(channel: String, messageID: String, peerID: String, nickname: String, text: String, timestampMs: Long, verified: Boolean) {
        messages.update { it + "[#$channel] <$nickname> $text" }
    }
    override fun onGroupMessage(groupID: String, messageID: String, peerID: String, nickname: String, text: String, timestampMs: Long, verified: Boolean) {
        messages.update { it + "[group] <$nickname> $text" }
    }
    override fun onGroupEvent(groupID: String, kind: String, name: String) = onGroupsChanged()   // joined | updated | removed: save groups
    override fun onVoiceFrame(burstID: String, peerID: String, nickname: String, seq: Long, index: Long, codec: Long, frame: ByteArray, isPrivate: Boolean) {
        // push into your Opus decoder / jitter buffer ordered by (seq, index)
    }
    override fun onVoiceEnd(burstID: String, peerID: String, verified: Boolean, isPrivate: Boolean) {}
}
```

## 9. Send

All calls are thread-safe. Some block briefly (signing takes about 1 ms), so call them off the main thread.

```kotlin
scope.launch(Dispatchers.IO) {
    node.sendPublic("hello")
    val id = node.sendPrivate(peerId, "hi")          // E2E, handshake on first use
    node.resendPrivate(peerId, id, "hi")             // no onDelivered(id) yet? same ID: shown once
    node.sendReadReceipt(peerId, id)
    node.sendPrivateFile(peerId, "photo.jpg", "image/jpeg", bytes)
    node.sendData(peerId, """{"kind":"ping"}""".toByteArray())
}
```

## 10. Contacts: invites and fingerprints

The 16-character peer ID is an address, not proof of who someone is. Add
contacts with an invite (a QR code) or by full fingerprint.

```kotlin
val invite: ByteArray = node.createInvite(0)       // 65 bytes -> show as a QR code (one use, 24 h)
val peerId = node.acceptInvite(scannedBytes)       // pins their fingerprint; pairs when nearby
node.pinFingerprint(fingerprint64Hex)              // or: fingerprint exchanged out of band
node.fingerprint()                                 // show yours, so two users can compare
```

`onSendFailed(peerID, messageID, reason)`: with `requireOfflineForwardSecrecy`,
a contact you never had a live session with cannot receive offline messages yet.
Tell the user.

## 11. Peers

```kotlin
data class Peer(val id: String, val nickname: String, val fingerprint: String,
                val online: Boolean, val direct: Boolean, val hasSession: Boolean)

fun peers(node: Node): List<Peer> {
    val arr = JSONArray(node.peersJSON())
    return (0 until arr.length()).map { i ->
        arr.getJSONObject(i).run {
            Peer(getString("id"), getString("nickname"), getString("fingerprint"),
                 getBoolean("online"), getBoolean("direct"), getBoolean("hasSession"))
        }
    }
}
```

## Channels, groups, voice

```kotlin
node.joinChannel("general")
node.sendChannel("general", "hi all")
val here = node.joinNearby(43.65, -79.38, 6)       // "geo:dpz83d" + 8 neighbours
node.sendChannel(here, "coffee?")

val gid = node.createGroup("hiking", "$bobId,$carolId")
node.sendGroup(gid, "meet at 7am")
node.removeGroupMembers(gid, carolId)              // rotates the key
                                                   // group keys changed -> onGroupEvent -> save (section 6)

val voice = node.startVoice("", 1)                 // "" = public, 1 = Opus
opusFrames.forEach { voice.write(it) }
voice.close()
```

## Also

```kotlin
node.useLAN("")                   // add Wi-Fi multicast next to BLE
node.useRelay("wss://host/ws")    // add an internet relay (auto-reconnects)
node.statsJSON()                  // counters
node.peerID()                     // "3099a72dc4793b3d"
node.fingerprint()                // show for verification
Mobile.ServiceUUID                // GATT IDs the driver uses
```

## Troubleshooting

| symptom | fix |
|---|---|
| `Bluetooth is turned off` exception from `useDriver` | ask the user to enable Bluetooth, then retry |
| others can't see this phone | the device has no peripheral support: `adapter.bluetoothLeAdvertiser == null` |
| mesh stops in the background | run in the foreground service, and exempt the app from battery optimisation |
| `logcat -s BitchatBle` is empty | permissions not granted |
