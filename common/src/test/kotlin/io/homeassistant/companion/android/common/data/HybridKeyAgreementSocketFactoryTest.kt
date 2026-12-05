package io.homeassistant.companion.android.common.data

import io.homeassistant.companion.android.common.util.SdkVersion
import io.mockk.Called
import io.mockk.every
import io.mockk.mockk
import io.mockk.verify
import java.io.IOException
import java.net.InetAddress
import java.net.Socket
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource

class HybridKeyAgreementSocketFactoryTest {
    @ParameterizedTest
    @ValueSource(ints = [24, 26, 36])
    fun `Given an older Android version when configuring TLS then the original factory is returned`(sdk: Int) {
        SdkVersion.sdkInt = sdk
        val delegate = mockk<SSLSocketFactory>()

        assertSame(delegate, context(delegate).socketFactoryWithHybridKeyAgreement())
        verify { delegate wasNot Called }
    }

    @Test
    fun `Given a different TLS provider when configuring TLS then its defaults are left unchanged`() {
        SdkVersion.sdkInt = 37
        val delegate = mockk<SSLSocketFactory>()

        assertSame(delegate, context(delegate, "OtherProvider").socketFactoryWithHybridKeyAgreement())
        verify { delegate wasNot Called }
    }

    @Test
    fun `Given platform defaults when creating a socket then hybrid and the classical groups are configured`() {
        val socket = socket()
        val factory = factory(socket)

        assertSame(socket, factory.createSocket())
        assertArrayEquals(arrayOf("X25519MLKEM768", "X25519", "secp256r1", "secp384r1"), socket.sslParameters.namedGroups)
    }

    @Test
    fun `Given explicit groups when creating a socket then their order and unrelated TLS parameters are preserved`() {
        val parameters = SSLParameters(arrayOf("TLS_AES_256_GCM_SHA384"), arrayOf("TLSv1.3"))
        parameters.namedGroups = arrayOf("secp384r1", "X25519")
        parameters.applicationProtocols = arrayOf("h2", "http/1.1")
        parameters.endpointIdentificationAlgorithm = "HTTPS"
        parameters.needClientAuth = true
        val socket = socket(parameters)

        factory(socket).createSocket()

        assertArrayEquals(arrayOf("X25519MLKEM768", "secp384r1", "X25519"), socket.sslParameters.namedGroups)
        assertArrayEquals(arrayOf("TLS_AES_256_GCM_SHA384"), socket.sslParameters.cipherSuites)
        assertArrayEquals(arrayOf("TLSv1.3"), socket.sslParameters.protocols)
        assertArrayEquals(arrayOf("h2", "http/1.1"), socket.sslParameters.applicationProtocols)
        assertEquals("HTTPS", socket.sslParameters.endpointIdentificationAlgorithm)
        assertEquals(true, socket.sslParameters.needClientAuth)
    }

    @Test
    fun `Given hybrid is already configured when creating a socket then its parameters are not rewritten`() {
        val parameters = SSLParameters().apply { namedGroups = arrayOf("X25519", "X25519MLKEM768") }
        val socket = socket(parameters)

        factory(socket).createSocket()

        assertArrayEquals(arrayOf("X25519", "X25519MLKEM768"), socket.sslParameters.namedGroups)
        verify(exactly = 0) { socket.sslParameters = any() }
    }

    @Test
    fun `Given explicitly disabled group negotiation when creating a socket then it stays disabled`() {
        val parameters = SSLParameters().apply { namedGroups = emptyArray() }
        val socket = socket(parameters)

        factory(socket).createSocket()

        verify(exactly = 0) { socket.sslParameters = any() }
    }

    @Test
    fun `Given a platform factory when using every socket overload then the original sockets and arguments are preserved`() {
        SdkVersion.sdkInt = 37
        val delegate = mockk<SSLSocketFactory>()
        val result = socket()
        val address = InetAddress.getLoopbackAddress()
        val transport = Socket()
        every { delegate.createSocket() } returns result
        every { delegate.createSocket("localhost", 443) } returns result
        every { delegate.createSocket("localhost", 443, address, 0) } returns result
        every { delegate.createSocket(address, 443) } returns result
        every { delegate.createSocket(address, 443, address, 0) } returns result
        every { delegate.createSocket(transport, "localhost", 443, true) } returns result
        val factory = context(delegate).socketFactoryWithHybridKeyAgreement()

        assertSame(result, factory.createSocket())
        assertSame(result, factory.createSocket("localhost", 443))
        assertSame(result, factory.createSocket("localhost", 443, address, 0))
        assertSame(result, factory.createSocket(address, 443))
        assertSame(result, factory.createSocket(address, 443, address, 0))
        assertSame(result, factory.createSocket(transport, "localhost", 443, true))
        verify(exactly = 1) { delegate.createSocket() }
        verify(exactly = 1) { delegate.createSocket("localhost", 443) }
        verify(exactly = 1) { delegate.createSocket("localhost", 443, address, 0) }
        verify(exactly = 1) { delegate.createSocket(address, 443) }
        verify(exactly = 1) { delegate.createSocket(address, 443, address, 0) }
        verify(exactly = 1) { delegate.createSocket(transport, "localhost", 443, true) }
    }

    @Test
    fun `Given a platform factory when querying cipher suites then the original lists are returned`() {
        SdkVersion.sdkInt = 37
        val delegate = mockk<SSLSocketFactory>()
        val defaults = arrayOf("TLS_AES_128_GCM_SHA256")
        val supported = arrayOf("TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384")
        every { delegate.defaultCipherSuites } returns defaults
        every { delegate.supportedCipherSuites } returns supported
        val factory = context(delegate).socketFactoryWithHybridKeyAgreement()

        assertArrayEquals(defaults, factory.defaultCipherSuites)
        assertArrayEquals(supported, factory.supportedCipherSuites)
    }

    @Test
    fun `Given socket configuration fails when creating a socket then it is closed and the original failure is propagated`() {
        val socket = socket()
        val failure = IllegalArgumentException("Unsupported configuration")
        every { socket.sslParameters = any() } throws failure
        every { socket.close() } returns Unit

        assertSame(failure, assertThrows(IllegalArgumentException::class.java) { factory(socket).createSocket() })
        verify(exactly = 1) { socket.close() }
    }

    @Test
    fun `Given configuration and cleanup fail when creating a socket then cleanup does not hide the configuration failure`() {
        val socket = socket()
        val failure = IllegalArgumentException("Unsupported configuration")
        val closeFailure = IOException("Unable to close socket")
        every { socket.sslParameters = any() } throws failure
        every { socket.close() } throws closeFailure

        assertSame(failure, assertThrows(IllegalArgumentException::class.java) { factory(socket).createSocket() })
        assertArrayEquals(arrayOf(closeFailure), failure.suppressed)
    }

    private fun factory(socket: SSLSocket): SSLSocketFactory {
        SdkVersion.sdkInt = 37
        val delegate = mockk<SSLSocketFactory>()
        every { delegate.createSocket() } returns socket
        return context(delegate).socketFactoryWithHybridKeyAgreement()
    }

    private fun context(factory: SSLSocketFactory, providerName: String = "AndroidOpenSSL"): SSLContext = mockk {
        every { socketFactory } returns factory
        every { provider } returns mockk { every { name } returns providerName }
    }

    private fun socket(initialParameters: SSLParameters = SSLParameters()): SSLSocket {
        var parameters = initialParameters
        return mockk {
            every { sslParameters } answers { parameters }
            every { sslParameters = any() } answers { parameters = firstArg() }
        }
    }
}
