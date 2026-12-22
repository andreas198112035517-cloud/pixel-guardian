package se.guardian.pixel.shield

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Test
import java.io.ByteArrayOutputStream

class DnsPacketCodecTest {

    private fun buildDnsQueryPayload(txId: Int, domain: String): ByteArray {
        val out = ByteArrayOutputStream()
        // Header (12 bytes)
        out.write((txId ushr 8) and 0xFF)
        out.write(txId and 0xFF)
        out.write(0x01) // RD = 1
        out.write(0x00)
        out.write(0x00)
        out.write(0x01) // QDCOUNT = 1
        out.write(0x00); out.write(0x00) // ANCOUNT
        out.write(0x00); out.write(0x00) // NSCOUNT
        out.write(0x00); out.write(0x00) // ARCOUNT
        for (lbl in domain.split('.')) {
            val bytes = lbl.toByteArray(Charsets.US_ASCII)
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0x00) // root terminator
        out.write(0x00); out.write(0x01) // QTYPE = A
        out.write(0x00); out.write(0x01) // QCLASS = IN
        return out.toByteArray()
    }

    @Test
    fun parseQueryAndSynthesizeValidNxdomainReply() {
        val srcIp = byteArrayOf(10, 211.toByte(), 254.toByte(), 2)
        val dstIp = byteArrayOf(1, 1, 1, 2)
        val dnsQuery = buildDnsQueryPayload(0xBEEF, "phishing-test.system-guardian.invalid")
        val pkt = DnsPacketCodec.buildIpv4UdpPacket(
            srcIp = srcIp,
            dstIp = dstIp,
            srcPort = 54321,
            dstPort = 53,
            payload = dnsQuery,
            payloadLen = dnsQuery.size,
        )

        val parsed = DnsPacketCodec.parseIpv4UdpDnsQuery(pkt, pkt.size)
        assertNotNull(parsed)
        requireNotNull(parsed)
        assertEquals("phishing-test.system-guardian.invalid", parsed.qName)
        assertEquals(0xBEEF, parsed.txId)
        assertEquals(54321, parsed.srcPort)
        assertEquals(53, parsed.dstPort)

        val nxReply = DnsPacketCodec.buildIpv4UdpNxdomainReply(parsed)
        // Verify swapped IPv4 addresses (1.1.1.2 -> 10.211.254.2)
        assertArrayEquals(dstIp, nxReply.copyOfRange(12, 16))
        assertArrayEquals(srcIp, nxReply.copyOfRange(16, 20))
        // Verify swapped UDP ports (53 -> 54321)
        val replySrcPort = ((nxReply[20].toInt() and 0xFF) shl 8) or (nxReply[21].toInt() and 0xFF)
        val replyDstPort = ((nxReply[22].toInt() and 0xFF) shl 8) or (nxReply[23].toInt() and 0xFF)
        assertEquals(53, replySrcPort)
        assertEquals(54321, replyDstPort)

        // Verify DNS response header flags: QR=1 (0x8000) and RCODE=3 (NXDOMAIN)
        val replyTxId = ((nxReply[28].toInt() and 0xFF) shl 8) or (nxReply[29].toInt() and 0xFF)
        val replyFlags = ((nxReply[30].toInt() and 0xFF) shl 8) or (nxReply[31].toInt() and 0xFF)
        assertEquals(0xBEEF, replyTxId)
        assertEquals(0x8000, replyFlags and 0x8000)
        assertEquals(3, replyFlags and 0x000F)
    }

    @Test
    fun forwardReplyPreservesUpstreamDnsPayload() {
        val srcIp = byteArrayOf(10, 211.toByte(), 254.toByte(), 2)
        val dstIp = byteArrayOf(1, 1, 1, 2)
        val dnsQuery = buildDnsQueryPayload(0x1234, "bankid.se")
        val pkt = DnsPacketCodec.buildIpv4UdpPacket(srcIp, dstIp, 40001, 53, dnsQuery, dnsQuery.size)
        val parsed = DnsPacketCodec.parseIpv4UdpDnsQuery(pkt)!!

        val fakeUpstream = byteArrayOf(0x12, 0x34, 0x81.toByte(), 0x80.toByte(), 0, 1, 0, 1, 0, 0, 0, 0)
        val reply = DnsPacketCodec.buildIpv4UdpDnsForwardReply(parsed, fakeUpstream, fakeUpstream.size)
        assertArrayEquals(dstIp, reply.copyOfRange(12, 16))
        assertArrayEquals(srcIp, reply.copyOfRange(16, 20))
        assertArrayEquals(fakeUpstream, reply.copyOfRange(28, 28 + fakeUpstream.size))
    }
}
