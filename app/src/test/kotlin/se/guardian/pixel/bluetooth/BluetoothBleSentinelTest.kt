package se.guardian.pixel.bluetooth

import android.bluetooth.BluetoothDevice
import org.junit.Assert.assertEquals
import org.junit.Test

class BluetoothBleSentinelTest {

    @Test
    fun unapprovedPairingCodeAndPureBleAreBlocked() {
        val approved = setOf("AA:BB:CC:11:22:33")

        val pairing = BluetoothBleSentinel.evaluateBluetoothEvent(
            eventAction = BluetoothDevice.ACTION_PAIRING_REQUEST,
            mac = "DE:AD:BE:EF:12:34",
            deviceType = BluetoothDevice.DEVICE_TYPE_DUAL,
            approvedMacs = approved,
            strictAllowlist = true,
            blockPureLeAndCodes = true,
        )
        assertEquals(BleEventVerdict.BLOCK_PAIRING_CODE, pairing.verdict)
        assertEquals("SG-BLE-004", pairing.code)

        val pureBle = BluetoothBleSentinel.evaluateBluetoothEvent(
            eventAction = BluetoothDevice.ACTION_ACL_CONNECTED,
            mac = "DE:AD:BE:EF:12:34",
            deviceType = BluetoothDevice.DEVICE_TYPE_LE,
            approvedMacs = approved,
            strictAllowlist = true,
            blockPureLeAndCodes = true,
        )
        assertEquals(BleEventVerdict.BLOCK_PURE_BLE, pureBle.verdict)
        assertEquals("SG-BLE-001", pureBle.code)

        val unapprovedClassic = BluetoothBleSentinel.evaluateBluetoothEvent(
            eventAction = BluetoothDevice.ACTION_ACL_CONNECTED,
            mac = "DE:AD:BE:EF:12:34",
            deviceType = BluetoothDevice.DEVICE_TYPE_CLASSIC,
            approvedMacs = approved,
            strictAllowlist = true,
            blockPureLeAndCodes = true,
        )
        assertEquals(BleEventVerdict.BLOCK_UNAPPROVED_ACL, unapprovedClassic.verdict)
    }

    @Test
    fun explicitlyApprovedDeviceIsAllowedEvenOnBleOrPairing() {
        val approved = setOf("AA:BB:CC:11:22:33")
        val ok = BluetoothBleSentinel.evaluateBluetoothEvent(
            eventAction = BluetoothDevice.ACTION_ACL_CONNECTED,
            mac = "aa:bb:cc:11:22:33",
            deviceType = BluetoothDevice.DEVICE_TYPE_LE,
            approvedMacs = approved,
            strictAllowlist = true,
            blockPureLeAndCodes = true,
        )
        assertEquals(BleEventVerdict.ALLOW, ok.verdict)
    }
}
