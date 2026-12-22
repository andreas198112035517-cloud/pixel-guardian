package se.guardian.pixel.shield

/**
 * Pure Kotlin RFC 1035 IPv4/UDP DNS query parser and NXDOMAIN/upstream response packet builder.
 */
object DnsPacketCodec {

    private const val IPV4_MIN_HEADER = 20
    private const val UDP_HEADER = 8
    private const val DNS_HEADER = 12
    private const val PROTO_UDP = 17

    data class ParsedDnsQuery(
        val srcIp: ByteArray,
        val dstIp: ByteArray,
        val srcPort: Int,
        val dstPort: Int,
        val txId: Int,
        val flags: Int,
        val qName: String,
        val qType: Int,
        val qClass: Int,
        val questionEndOffsetInDns: Int,
        val dnsPayload: ByteArray,
    )

    fun parseIpv4UdpDnsQuery(packet: ByteArray, length: Int = packet.size): ParsedDnsQuery? {
        if (length < IPV4_MIN_HEADER + UDP_HEADER + DNS_HEADER) return null
        val version = (packet[0].toInt() ushr 4) and 0x0F
        if (version != 4) return null
        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < IPV4_MIN_HEADER || length < ihl + UDP_HEADER + DNS_HEADER) return null
        val proto = packet[9].toInt() and 0xFF
        if (proto != PROTO_UDP) return null

        val srcIp = packet.copyOfRange(12, 16)
        val dstIp = packet.copyOfRange(16, 20)

        val udpStart = ihl
        val srcPort = readU16(packet, udpStart)
        val dstPort = readU16(packet, udpStart + 2)
        if (dstPort != 53) return null
        val udpLen = readU16(packet, udpStart + 4)
        val dnsStart = udpStart + UDP_HEADER
        val dnsLen = minOf(length - dnsStart, udpLen - UDP_HEADER)
        if (dnsLen < DNS_HEADER) return null

        val dns = packet.copyOfRange(dnsStart, dnsStart + dnsLen)
        val txId = readU16(dns, 0)
        val flags = readU16(dns, 2)
        val isQuery = (flags and 0x8000) == 0
        if (!isQuery) return null
        val qdCount = readU16(dns, 4)
        if (qdCount < 1) return null

        val (qName, afterName) = parseQName(dns, DNS_HEADER) ?: return null
        if (afterName + 4 > dns.size) return null
        val qType = readU16(dns, afterName)
        val qClass = readU16(dns, afterName + 2)

        return ParsedDnsQuery(
            srcIp = srcIp,
            dstIp = dstIp,
            srcPort = srcPort,
            dstPort = dstPort,
            txId = txId,
            flags = flags,
            qName = qName,
            qType = qType,
            qClass = qClass,
            questionEndOffsetInDns = afterName + 4,
            dnsPayload = dns,
        )
    }

    fun buildIpv4UdpNxdomainReply(query: ParsedDnsQuery): ByteArray {
        val questionSectionLen = (query.questionEndOffsetInDns - DNS_HEADER).coerceAtLeast(0)
        val dnsOut = ByteArray(DNS_HEADER + questionSectionLen)
        writeU16(dnsOut, 0, query.txId)
        // QR=1 (0x8000) | preserve RD (0x0100) | RA=1 (0x0080) | RCODE=3 NXDOMAIN (0x0003)
        val rdBit = query.flags and 0x0100
        writeU16(dnsOut, 2, 0x8083 or rdBit)
        writeU16(dnsOut, 4, 1) // QDCOUNT = 1
        writeU16(dnsOut, 6, 0) // ANCOUNT = 0
        writeU16(dnsOut, 8, 0) // NSCOUNT = 0
        writeU16(dnsOut, 10, 0) // ARCOUNT = 0
        System.arraycopy(query.dnsPayload, DNS_HEADER, dnsOut, DNS_HEADER, questionSectionLen)
        return buildIpv4UdpPacket(
            srcIp = query.dstIp,
            dstIp = query.srcIp,
            srcPort = query.dstPort,
            dstPort = query.srcPort,
            payload = dnsOut,
            payloadLen = dnsOut.size,
        )
    }

    fun buildIpv4UdpDnsForwardReply(
        query: ParsedDnsQuery,
        dnsResponsePayload: ByteArray,
        responseLen: Int = dnsResponsePayload.size,
    ): ByteArray {
        return buildIpv4UdpPacket(
            srcIp = query.dstIp,
            dstIp = query.srcIp,
            srcPort = query.dstPort,
            dstPort = query.srcPort,
            payload = dnsResponsePayload,
            payloadLen = responseLen,
        )
    }

    fun buildIpv4UdpPacket(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray,
        payloadLen: Int,
    ): ByteArray {
        val udpLen = UDP_HEADER + payloadLen
        val totalLen = IPV4_MIN_HEADER + udpLen
        val out = ByteArray(totalLen)

        // IPv4 header
        out[0] = 0x45.toByte()
        out[1] = 0x00
        writeU16(out, 2, totalLen)
        writeU16(out, 4, 0x4A12)
        writeU16(out, 6, 0x4000) // Don't fragment
        out[8] = 64 // TTL
        out[9] = PROTO_UDP.toByte()
        writeU16(out, 10, 0)
        System.arraycopy(srcIp, 0, out, 12, 4)
        System.arraycopy(dstIp, 0, out, 16, 4)
        writeU16(out, 10, computeChecksum(out, 0, IPV4_MIN_HEADER))

        // UDP header
        writeU16(out, IPV4_MIN_HEADER, srcPort)
        writeU16(out, IPV4_MIN_HEADER + 2, dstPort)
        writeU16(out, IPV4_MIN_HEADER + 4, udpLen)
        writeU16(out, IPV4_MIN_HEADER + 6, 0)
        System.arraycopy(payload, 0, out, IPV4_MIN_HEADER + UDP_HEADER, payloadLen)

        val udpCsum = computeUdpChecksum(srcIp, dstIp, out, IPV4_MIN_HEADER, udpLen)
        writeU16(out, IPV4_MIN_HEADER + 6, if (udpCsum == 0) 0xFFFF else udpCsum)
        return out
    }

    private fun parseQName(dns: ByteArray, start: Int): Pair<String, Int>? {
        var idx = start
        val labels = mutableListOf<String>()
        var hops = 0
        while (idx < dns.size && hops < 128) {
            val len = dns[idx].toInt() and 0xFF
            if (len == 0) {
                return labels.joinToString(".") to (idx + 1)
            }
            if ((len and 0xC0) != 0) {
                // Compression pointers are unusual in standard client QNAMEs; stop cleanly
                return null
            }
            idx++
            if (idx + len > dns.size) return null
            labels.add(String(dns, idx, len, Charsets.US_ASCII))
            idx += len
            hops++
        }
        return null
    }

    private fun computeChecksum(buf: ByteArray, offset: Int, len: Int): Int {
        var sum = 0L
        var i = offset
        val end = offset + len
        while (i + 1 < end) {
            sum += (((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)).toLong()
            i += 2
        }
        if (i < end) {
            sum += ((buf[i].toInt() and 0xFF) shl 8).toLong()
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFFL).toInt()
    }

    private fun computeUdpChecksum(
        srcIp: ByteArray,
        dstIp: ByteArray,
        packet: ByteArray,
        udpOffset: Int,
        udpLen: Int,
    ): Int {
        var sum = 0L
        sum += readU16(srcIp, 0).toLong()
        sum += readU16(srcIp, 2).toLong()
        sum += readU16(dstIp, 0).toLong()
        sum += readU16(dstIp, 2).toLong()
        sum += PROTO_UDP.toLong()
        sum += udpLen.toLong()

        var i = udpOffset
        val end = udpOffset + udpLen
        while (i + 1 < end) {
            sum += readU16(packet, i).toLong()
            i += 2
        }
        if (i < end) {
            sum += ((packet[i].toInt() and 0xFF) shl 8).toLong()
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFFL).toInt()
    }

    private fun readU16(buf: ByteArray, offset: Int): Int =
        ((buf[offset].toInt() and 0xFF) shl 8) or (buf[offset + 1].toInt() and 0xFF)

    private fun writeU16(buf: ByteArray, offset: Int, value: Int) {
        buf[offset] = ((value ushr 8) and 0xFF).toByte()
        buf[offset + 1] = (value and 0xFF).toByte()
    }
}
