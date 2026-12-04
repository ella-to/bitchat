// BitchatBleDriver: Android Bluetooth LE radio for the bitchat-pq mesh.
//
// It implements the gomobile-generated `mobile.Driver` interface from
// bitchat.aar (built with `gomobile bind -target=android ella.to/bitchat/mobile`).
// Go does everything protocol-related (chunking, routing, crypto); this
// class only moves opaque chunks over GATT:
//
//   * peripheral role: GATT server with one characteristic
//     (read | write | write-without-response | notify) + advertising
//   * central role:   scan for the service, connect, request MTU 517,
//     subscribe to notifications, write-without-response
//
// Every subscribed connection is a link: "p:<addr>" when we are central,
// "c:<addr>" when a remote central subscribed to us.
//
// Required permissions (request at runtime before calling Node.useDriver):
//   API 31+: BLUETOOTH_SCAN (neverForLocation), BLUETOOTH_CONNECT, BLUETOOTH_ADVERTISE
//   API <31: BLUETOOTH, BLUETOOTH_ADMIN, ACCESS_FINE_LOCATION
// For background operation run the node inside a foreground service
// (foregroundServiceType="connectedDevice").

package to.ella.bitchat

import android.annotation.SuppressLint
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothStatusCodes
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.ParcelUuid
import android.os.SystemClock
import android.util.Log
import java.util.ArrayDeque
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import mobile.Driver
import mobile.DriverEvents

@SuppressLint("MissingPermission")
class BitchatBleDriver(context: Context) : Driver {

    private companion object {
        const val TAG = "BitchatBle"
        val CCCD: UUID = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")
        const val MAX_QUEUED_BYTES = 1 shl 20
        const val CONNECT_TIMEOUT_MS = 10_000L
        const val RETRY_BACKOFF_MS = 30_000L
        const val OP_WATCHDOG_MS = 2_000L
        const val REQUESTED_MTU = 517
        const val DEFAULT_ATT_MTU = 23
    }

    private val appContext = context.applicationContext
    private val manager = appContext.getSystemService(Context.BLUETOOTH_SERVICE) as BluetoothManager
    private val thread = HandlerThread("bitchat-ble").apply { start() }
    private val handler = Handler(thread.looper)

    @Volatile private var events: DriverEvents? = null
    @Volatile private var running = false
    private lateinit var serviceUuid: UUID
    private lateinit var charUuid: UUID
    private var maxCentralLinks = 6

    private var server: BluetoothGattServer? = null
    private var serverChar: BluetoothGattCharacteristic? = null

    /** A subscribed connection. Fields other than [queued] are handler-thread only. */
    private class Link(val id: String) {
        val queue = ArrayDeque<ByteArray>()
        val queued = AtomicInteger(0)
        var busy = false
        var opSeq = 0L
        var gatt: BluetoothGatt? = null              // central role
        var char: BluetoothGattCharacteristic? = null // central role
        var device: BluetoothDevice? = null          // peripheral role
    }

    // Handler-thread state.
    private val links = HashMap<String, Link>()
    private val connecting = HashMap<String, BluetoothGatt>()
    private val centralMtu = HashMap<String, Int>()
    private val serverMtu = HashMap<String, Int>()
    private val failures = HashMap<String, Long>()

    // Read from Go threads in write().
    private val active = ConcurrentHashMap<String, Link>()

    // ---------------------------------------------------------------- Driver

    override fun start(serviceUUID: String, characteristicUUID: String, maxCentralLinks: Long, events: DriverEvents) {
        val adapter = manager.adapter ?: throw Exception("Bluetooth not available")
        if (!adapter.isEnabled) throw Exception("Bluetooth is turned off")
        serviceUuid = UUID.fromString(serviceUUID)
        charUuid = UUID.fromString(characteristicUUID)
        this.maxCentralLinks = maxCentralLinks.toInt()
        this.events = events
        running = true
        handler.post {
            startServer()
            startScan()
        }
    }

    override fun write(link: String, chunk: ByteArray) {
        val l = active[link] ?: throw Exception("unknown link")
        // Bounded queue: wait briefly for space (flow control), then give up.
        val deadline = SystemClock.uptimeMillis() + 2_000
        while (l.queued.get() + chunk.size > MAX_QUEUED_BYTES) {
            if (!running || active[link] == null) throw Exception("unknown link")
            if (SystemClock.uptimeMillis() > deadline) throw Exception("queue full")
            Thread.sleep(5)
        }
        l.queued.addAndGet(chunk.size)
        handler.post {
            l.queue.addLast(chunk)
            drain(l)
        }
    }

    override fun stop() {
        if (!running) return
        running = false
        val done = CountDownLatch(1)
        handler.post {
            try {
                manager.adapter?.bluetoothLeScanner?.stopScan(scanCallback)
                manager.adapter?.bluetoothLeAdvertiser?.stopAdvertising(advertiseCallback)
            } catch (e: Exception) {
                Log.w(TAG, "stop scan/advertise", e)
            }
            for (l in links.values) l.gatt?.let { it.disconnect(); it.close() }
            for (g in connecting.values) { g.disconnect(); g.close() }
            server?.close()
            server = null
            links.clear(); active.clear(); connecting.clear()
            done.countDown()
        }
        done.await(3, TimeUnit.SECONDS)
        events = null
    }

    // ---------------------------------------------------------- link helpers

    private fun linkUp(l: Link, mtu: Int) {
        links[l.id] = l
        active[l.id] = l
        if (running) events?.linkUp(l.id, mtu.toLong(), false)
    }

    private fun linkDown(id: String) {
        val l = links.remove(id) ?: return
        active.remove(id)
        l.queue.clear()
        if (running) events?.linkDown(id)
    }

    private fun data(id: String, value: ByteArray?) {
        if (value == null || value.isEmpty() || !running) return
        events?.data(id, value)
    }

    /** Sends the next queued chunk on [l]; one GATT operation in flight per link. */
    private fun drain(l: Link) {
        if (l.busy || !running || links[l.id] !== l) return
        val chunk = l.queue.peekFirst() ?: return
        val ok = if (l.gatt != null) writeCentral(l, chunk) else notifyCentral(l, chunk)
        if (!ok) {
            handler.postDelayed({ drain(l) }, 10) // stack busy: retry shortly
            return
        }
        l.queue.removeFirst()
        l.queued.addAndGet(-chunk.size)
        l.busy = true
        val seq = ++l.opSeq
        handler.postDelayed({
            if (l.busy && l.opSeq == seq) { l.busy = false; drain(l) } // lost callback
        }, OP_WATCHDOG_MS)
    }

    private fun opComplete(id: String) {
        val l = links[id] ?: return
        l.busy = false
        drain(l)
    }

    @Suppress("DEPRECATION")
    private fun writeCentral(l: Link, chunk: ByteArray): Boolean {
        val gatt = l.gatt ?: return false
        val ch = l.char ?: return false
        return if (Build.VERSION.SDK_INT >= 33) {
            gatt.writeCharacteristic(ch, chunk, BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE) ==
                BluetoothStatusCodes.SUCCESS
        } else {
            ch.writeType = BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE
            ch.value = chunk
            gatt.writeCharacteristic(ch)
        }
    }

    @Suppress("DEPRECATION")
    private fun notifyCentral(l: Link, chunk: ByteArray): Boolean {
        val srv = server ?: return false
        val ch = serverChar ?: return false
        val dev = l.device ?: return false
        return if (Build.VERSION.SDK_INT >= 33) {
            srv.notifyCharacteristicChanged(dev, ch, false, chunk) == BluetoothStatusCodes.SUCCESS
        } else {
            ch.value = chunk
            srv.notifyCharacteristicChanged(dev, ch, false)
        }
    }

    // -------------------------------------------------------- peripheral role

    private fun startServer() {
        val srv = manager.openGattServer(appContext, serverCallback) ?: run {
            Log.e(TAG, "openGattServer failed"); return
        }
        val ch = BluetoothGattCharacteristic(
            charUuid,
            BluetoothGattCharacteristic.PROPERTY_READ or BluetoothGattCharacteristic.PROPERTY_WRITE or
                BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE or BluetoothGattCharacteristic.PROPERTY_NOTIFY,
            BluetoothGattCharacteristic.PERMISSION_READ or BluetoothGattCharacteristic.PERMISSION_WRITE,
        )
        ch.addDescriptor(
            BluetoothGattDescriptor(CCCD, BluetoothGattDescriptor.PERMISSION_READ or BluetoothGattDescriptor.PERMISSION_WRITE),
        )
        val svc = BluetoothGattService(serviceUuid, BluetoothGattService.SERVICE_TYPE_PRIMARY)
        svc.addCharacteristic(ch)
        server = srv
        serverChar = ch
        srv.addService(svc) // advertising starts in onServiceAdded
    }

    private fun startAdvertising() {
        val adv = manager.adapter?.bluetoothLeAdvertiser ?: run {
            Log.w(TAG, "peripheral mode not supported on this device"); return
        }
        val settings = AdvertiseSettings.Builder()
            .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_LATENCY)
            .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_MEDIUM)
            .setConnectable(true)
            .build()
        val data = AdvertiseData.Builder()
            .addServiceUuid(ParcelUuid(serviceUuid))
            .setIncludeDeviceName(false)
            .build()
        adv.startAdvertising(settings, data, advertiseCallback)
    }

    private val advertiseCallback = object : AdvertiseCallback() {
        override fun onStartFailure(errorCode: Int) {
            Log.w(TAG, "advertising failed: $errorCode")
        }
    }

    private val serverCallback = object : BluetoothGattServerCallback() {
        override fun onServiceAdded(status: Int, service: BluetoothGattService) {
            handler.post { if (running) startAdvertising() }
        }

        override fun onConnectionStateChange(device: BluetoothDevice, status: Int, newState: Int) {
            if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                handler.post {
                    serverMtu.remove(device.address)
                    linkDown("c:" + device.address)
                }
            }
        }

        override fun onMtuChanged(device: BluetoothDevice, mtu: Int) {
            handler.post {
                serverMtu[device.address] = mtu
                links["c:" + device.address]?.let { linkUp(it, mtu - 3) } // refresh MTU
            }
        }

        override fun onCharacteristicWriteRequest(
            device: BluetoothDevice, requestId: Int, characteristic: BluetoothGattCharacteristic,
            preparedWrite: Boolean, responseNeeded: Boolean, offset: Int, value: ByteArray?,
        ) {
            if (responseNeeded) server?.sendResponse(device, requestId, android.bluetooth.BluetoothGatt.GATT_SUCCESS, 0, null)
            data("c:" + device.address, value)
        }

        override fun onCharacteristicReadRequest(
            device: BluetoothDevice, requestId: Int, offset: Int, characteristic: BluetoothGattCharacteristic,
        ) {
            server?.sendResponse(device, requestId, android.bluetooth.BluetoothGatt.GATT_SUCCESS, 0, ByteArray(0))
        }

        override fun onDescriptorWriteRequest(
            device: BluetoothDevice, requestId: Int, descriptor: BluetoothGattDescriptor,
            preparedWrite: Boolean, responseNeeded: Boolean, offset: Int, value: ByteArray?,
        ) {
            if (responseNeeded) server?.sendResponse(device, requestId, android.bluetooth.BluetoothGatt.GATT_SUCCESS, 0, null)
            if (descriptor.uuid != CCCD) return
            val enable = value != null && value.contentEquals(BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE)
            val id = "c:" + device.address
            handler.post {
                if (enable) {
                    val l = links[id] ?: Link(id).also { it.device = device }
                    linkUp(l, (serverMtu[device.address] ?: DEFAULT_ATT_MTU) - 3)
                } else {
                    linkDown(id)
                }
            }
        }

        override fun onDescriptorReadRequest(
            device: BluetoothDevice, requestId: Int, offset: Int, descriptor: BluetoothGattDescriptor,
        ) {
            val v = if (links.containsKey("c:" + device.address)) BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
            else BluetoothGattDescriptor.DISABLE_NOTIFICATION_VALUE
            server?.sendResponse(device, requestId, android.bluetooth.BluetoothGatt.GATT_SUCCESS, 0, v)
        }

        override fun onNotificationSent(device: BluetoothDevice, status: Int) {
            handler.post { opComplete("c:" + device.address) }
        }
    }

    // ----------------------------------------------------------- central role

    private fun startScan() {
        val scanner = manager.adapter?.bluetoothLeScanner ?: return
        val filters = listOf(ScanFilter.Builder().setServiceUuid(ParcelUuid(serviceUuid)).build())
        val settings = ScanSettings.Builder()
            .setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY)
            .build()
        scanner.startScan(filters, settings, scanCallback)
    }

    private val scanCallback = object : ScanCallback() {
        override fun onScanResult(callbackType: Int, result: ScanResult) {
            val device = result.device
            handler.post { maybeConnect(device) }
        }

        override fun onScanFailed(errorCode: Int) {
            Log.w(TAG, "scan failed: $errorCode")
        }
    }

    private fun maybeConnect(device: BluetoothDevice) {
        if (!running) return
        val id = "p:" + device.address
        if (links.containsKey(id) || connecting.containsKey(id)) return
        val failedAt = failures[id]
        if (failedAt != null && SystemClock.uptimeMillis() - failedAt < RETRY_BACKOFF_MS) return
        val centralLinks = links.values.count { it.gatt != null }
        if (centralLinks + connecting.size >= maxCentralLinks) return

        val gatt = device.connectGatt(appContext, false, gattCallback, BluetoothDevice.TRANSPORT_LE) ?: return
        connecting[id] = gatt
        handler.postDelayed({
            if (connecting.remove(id) != null) {
                failures[id] = SystemClock.uptimeMillis()
                gatt.disconnect(); gatt.close()
            }
        }, CONNECT_TIMEOUT_MS)
    }

    private fun failConnect(gatt: BluetoothGatt) {
        val id = "p:" + gatt.device.address
        handler.post {
            connecting.remove(id)
            failures[id] = SystemClock.uptimeMillis()
        }
        gatt.disconnect()
    }

    private val gattCallback = object : BluetoothGattCallback() {
        override fun onConnectionStateChange(gatt: BluetoothGatt, status: Int, newState: Int) {
            val id = "p:" + gatt.device.address
            when (newState) {
                BluetoothProfile.STATE_CONNECTED -> {
                    if (!gatt.requestMtu(REQUESTED_MTU)) gatt.discoverServices()
                }
                BluetoothProfile.STATE_DISCONNECTED -> handler.post {
                    connecting.remove(id)
                    centralMtu.remove(id)
                    linkDown(id)
                    gatt.close()
                }
            }
        }

        override fun onMtuChanged(gatt: BluetoothGatt, mtu: Int, status: Int) {
            val id = "p:" + gatt.device.address
            handler.post { centralMtu[id] = mtu }
            gatt.discoverServices()
        }

        @Suppress("DEPRECATION")
        override fun onServicesDiscovered(gatt: BluetoothGatt, status: Int) {
            val ch = gatt.getService(serviceUuid)?.getCharacteristic(charUuid)
            val cccd = ch?.getDescriptor(CCCD)
            if (status != BluetoothGatt.GATT_SUCCESS || ch == null || cccd == null) {
                failConnect(gatt); return
            }
            gatt.setCharacteristicNotification(ch, true)
            val ok = if (Build.VERSION.SDK_INT >= 33) {
                gatt.writeDescriptor(cccd, BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE) == BluetoothStatusCodes.SUCCESS
            } else {
                cccd.value = BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
                gatt.writeDescriptor(cccd)
            }
            if (!ok) failConnect(gatt)
        }

        override fun onDescriptorWrite(gatt: BluetoothGatt, descriptor: BluetoothGattDescriptor, status: Int) {
            if (status != BluetoothGatt.GATT_SUCCESS) { failConnect(gatt); return }
            val id = "p:" + gatt.device.address
            val ch = descriptor.characteristic
            handler.post {
                connecting.remove(id)
                if (!running) return@post
                val l = Link(id).also { it.gatt = gatt; it.char = ch }
                linkUp(l, (centralMtu[id] ?: DEFAULT_ATT_MTU) - 3)
            }
        }

        // API 33+
        override fun onCharacteristicChanged(gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic, value: ByteArray) {
            data("p:" + gatt.device.address, value)
        }

        // API < 33
        @Deprecated("Deprecated in Java")
        @Suppress("DEPRECATION")
        override fun onCharacteristicChanged(gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic) {
            if (Build.VERSION.SDK_INT < 33) data("p:" + gatt.device.address, characteristic.value)
        }

        override fun onCharacteristicWrite(gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic, status: Int) {
            val id = "p:" + gatt.device.address
            handler.post { opComplete(id) }
        }
    }
}
