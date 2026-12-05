package io.homeassistant.companion.android.common.data

import androidx.annotation.RequiresApi
import io.homeassistant.companion.android.common.util.SdkVersion
import java.net.InetAddress
import java.net.Socket
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

private const val NAMED_GROUPS_API_LEVEL = 37
private const val ANDROID_TLS_PROVIDER = "AndroidOpenSSL"
private const val HYBRID_KEY_AGREEMENT = "X25519MLKEM768"

/** Adds hybrid key agreement to Android's platform TLS sockets where named groups are configurable. */
internal fun SSLContext.socketFactoryWithHybridKeyAgreement(): SSLSocketFactory {
    val factory = socketFactory
    return if (SdkVersion.isAtLeast(NAMED_GROUPS_API_LEVEL) && provider.name == ANDROID_TLS_PROVIDER) {
        HybridKeyAgreementSocketFactory(factory)
    } else {
        factory
    }
}

@RequiresApi(NAMED_GROUPS_API_LEVEL)
private class HybridKeyAgreementSocketFactory(private val delegate: SSLSocketFactory) : SSLSocketFactory() {
    override fun getDefaultCipherSuites(): Array<String> = delegate.defaultCipherSuites

    override fun getSupportedCipherSuites(): Array<String> = delegate.supportedCipherSuites

    override fun createSocket(): Socket = configure(delegate.createSocket())

    override fun createSocket(host: String?, port: Int): Socket = configure(delegate.createSocket(host, port))

    override fun createSocket(host: String?, port: Int, localHost: InetAddress?, localPort: Int): Socket =
        configure(delegate.createSocket(host, port, localHost, localPort))

    override fun createSocket(host: InetAddress?, port: Int): Socket = configure(delegate.createSocket(host, port))

    override fun createSocket(address: InetAddress?, port: Int, localAddress: InetAddress?, localPort: Int): Socket =
        configure(delegate.createSocket(address, port, localAddress, localPort))

    override fun createSocket(socket: Socket?, host: String?, port: Int, autoClose: Boolean): Socket =
        configure(delegate.createSocket(socket, host, port, autoClose))

    private fun configure(socket: Socket): Socket = try {
        configureParameters(socket as SSLSocket)
        socket
    } catch (exception: RuntimeException) {
        // The caller never receives this socket if configuration fails.
        socket.use { throw exception }
    }

    private fun configureParameters(sslSocket: SSLSocket) {
        val parameters = sslSocket.sslParameters
        // Android's provider returns null until groups have been explicitly configured. Match its
        // classical defaults rather than replacing its trust manager or installing another provider.
        // https://github.com/google/conscrypt/blob/dbd45d1b1d69eaacaa2027660ea857a43b230e28/common/src/main/java/org/conscrypt/NativeSsl.java#L442-L448
        val groups = parameters.namedGroups ?: arrayOf("X25519", "secp256r1", "secp384r1")
        if (groups.isNotEmpty() && HYBRID_KEY_AGREEMENT !in groups) {
            parameters.namedGroups = arrayOf(HYBRID_KEY_AGREEMENT) + groups
            sslSocket.sslParameters = parameters
        }
    }
}
