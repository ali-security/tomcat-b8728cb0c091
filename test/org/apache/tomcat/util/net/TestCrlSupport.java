/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tomcat.util.net;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.junit.runners.Parameterized.Parameter;
import org.junit.runners.Parameterized.Parameters;

import org.apache.catalina.Context;
import org.apache.catalina.LifecycleState;
import org.apache.catalina.connector.Connector;
import org.apache.catalina.core.AprLifecycleListener;
import org.apache.catalina.core.StandardServer;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.jni.Library;
import org.apache.tomcat.util.buf.ByteChunk;
import org.apache.tomcat.util.codec.binary.Base64;
import org.apache.tomcat.util.net.SSLHostConfigCertificate.Type;

/**
 * Tests that a CRL configured on a connector is applied consistently by every
 * TLS implementation, regardless of whether the server certificate is provided
 * via a key store or via PEM files.
 * <p>
 * The OpenSSL implementation used to configure the CRL only when the server
 * certificate and key were supplied as PEM files, so with a key store the CRL
 * was silently dropped.
 * <p>
 * The certificates and CRL used here are issued by a dedicated test CA, see
 * keystore-info.txt.
 */
@RunWith(Parameterized.class)
public class TestCrlSupport extends TomcatBaseTest {

    private static final String SSL_DIR = "test/org/apache/tomcat/util/net/";
    private static final String LOCALHOST_JKS = SSL_DIR + "localhost.jks";
    private static final String LOCALHOST_CERT_PEM = SSL_DIR + "localhost-cert.pem";
    private static final String LOCALHOST_KEY_PEM = SSL_DIR + "localhost-key.pem";
    private static final String JKS_PASS = "changeit";

    private static final String CRL_CA_CERT_PEM = SSL_DIR + "crl-ca-cert.pem";
    private static final String CRL_PEM = SSL_DIR + "crl-ca-crl.pem";
    private static final String CLIENT_VALID_PEM = SSL_DIR + "user-crl-valid.pem";
    private static final String CLIENT_REVOKED_PEM = SSL_DIR + "user-crl-revoked.pem";

    private static final String JSSE_IMPLEMENTATION =
            "org.apache.tomcat.util.net.jsse.JSSEImplementation";
    private static final String OPENSSL_IMPLEMENTATION =
            "org.apache.tomcat.util.net.openssl.OpenSSLImplementation";

    private static final String KEYSTORE = "KEYSTORE";
    private static final String PEM = "PEM";

    @Parameters(name = "{0} with OpenSSL trust {2}, server certificate from {4}")
    public static Collection<Object[]> parameters() {
        List<Object[]> parameterSets = new ArrayList<>();
        // JSSE always takes the client certificate trust from a trust store
        parameterSets.add(new Object[] {
                "JSSE", Boolean.FALSE, Boolean.FALSE, JSSE_IMPLEMENTATION, KEYSTORE });
        parameterSets.add(new Object[] {
                "JSSE", Boolean.FALSE, Boolean.FALSE, JSSE_IMPLEMENTATION, PEM });
        /*
         * The OpenSSL implementation takes the client certificate trust from
         * the trust store when the server certificate is provided via a key
         * store and from the CA certificate file when it is provided via PEM
         * files.
         */
        parameterSets.add(new Object[] {
                "OpenSSL", Boolean.TRUE, Boolean.FALSE, OPENSSL_IMPLEMENTATION, KEYSTORE });
        parameterSets.add(new Object[] {
                "OpenSSL", Boolean.TRUE, Boolean.TRUE, OPENSSL_IMPLEMENTATION, PEM });
        return parameterSets;
    }

    @Parameter(0)
    public String connectorName;

    @Parameter(1)
    public boolean useOpenSSL;

    @Parameter(2)
    public boolean useOpenSSLTrust;

    @Parameter(3)
    public String sslImplementationName;

    @Parameter(4)
    public String serverCertificateStoreType;


    @Override
    public void setUp() throws Exception {
        super.setUp();

        Tomcat tomcat = getTomcatInstance();

        configureSslImplementation(tomcat);

        Connector connector = tomcat.getConnector();
        connector.setSecure(true);
        Assert.assertTrue(connector.setProperty("SSLEnabled", "true"));

        SSLHostConfig sslHostConfig = new SSLHostConfig();
        SSLHostConfigCertificate certificate =
                new SSLHostConfigCertificate(sslHostConfig, Type.UNDEFINED);
        sslHostConfig.addCertificate(certificate);
        connector.addSslHostConfig(sslHostConfig);

        sslHostConfig.setSslProtocol("tls");
        // Use TLSv1.2 so a rejected client certificate always fails the handshake
        sslHostConfig.setProtocols(Constants.SSL_PROTO_TLSv1_2);
        sslHostConfig.setCertificateVerification("required");

        // Server certificate (issued by the standard test CA)
        if (KEYSTORE.equals(serverCertificateStoreType)) {
            certificate.setCertificateKeystoreFile(new File(LOCALHOST_JKS).getAbsolutePath());
        } else {
            certificate.setCertificateFile(new File(LOCALHOST_CERT_PEM).getAbsolutePath());
            certificate.setCertificateKeyFile(new File(LOCALHOST_KEY_PEM).getAbsolutePath());
        }

        // Client certificate trust (the CRL test CA)
        if (useOpenSSLTrust) {
            sslHostConfig.setCaCertificateFile(new File(CRL_CA_CERT_PEM).getAbsolutePath());
        } else {
            KeyStore trustStore = KeyStore.getInstance(KeyStore.getDefaultType());
            trustStore.load(null, null);
            trustStore.setCertificateEntry("ca", loadCertificates(CRL_CA_CERT_PEM)[0]);
            sslHostConfig.setTrustStore(trustStore);
        }

        // The CRL revokes the user-crl-revoked certificate
        sslHostConfig.setCertificateRevocationListFile(new File(CRL_PEM).getAbsolutePath());

        // No file system docBase required
        Context ctx = tomcat.addContext("", null);
        Tomcat.addServlet(ctx, "simple", new TesterSupport.SimpleServlet());
        ctx.addServletMappingDecoded("/", "simple");
    }


    /*
     * Control for testRevokedClientCertificateIsRejected(). A client
     * certificate that is not revoked must be accepted.
     */
    @Test
    public void testValidClientCertificateIsAccepted() throws Exception {
        configureClient(CLIENT_VALID_PEM);

        startAndCheckConnector();

        ByteChunk res = getUrl("https://localhost:" + getPort() + "/");
        Assert.assertEquals("OK", res.toString());
    }


    /*
     * A client certificate listed in the configured CRL must be rejected. With
     * a server certificate from a key store, the OpenSSL implementation used to
     * skip the CRL configuration entirely.
     */
    @Test
    public void testRevokedClientCertificateIsRejected() throws Exception {
        configureClient(CLIENT_REVOKED_PEM);

        startAndCheckConnector();

        ByteChunk res = null;
        try {
            res = getUrl("https://localhost:" + getPort() + "/");
        } catch (IOException expected) {
            // Expected. The TLS handshake failed as the client certificate has
            // been revoked.
        }
        Assert.assertNull("Revoked client certificate was accepted", res);
    }


    private void configureSslImplementation(Tomcat tomcat) {
        Connector connector = tomcat.getConnector();
        boolean apr = connector.getProtocolHandlerClassName().contains("Apr");
        if (apr) {
            // The APR connector always uses OpenSSL and requires PEM files
            Assume.assumeTrue("The APR connector only supports the OpenSSL implementation",
                    useOpenSSL);
            Assume.assumeTrue("The APR connector only supports PEM certificates",
                    PEM.equals(serverCertificateStoreType));
        }
        if (useOpenSSL) {
            if (!apr) {
                AprLifecycleListener listener = new AprLifecycleListener();
                listener.setSSLRandomSeed("/dev/urandom");
                StandardServer server = (StandardServer) tomcat.getServer();
                server.addLifecycleListener(listener);
            }
            Assume.assumeTrue("Tomcat Native is not available",
                    AprLifecycleListener.isAprAvailable());
            String nativeVersion = Library.TCN_MAJOR_VERSION + "." +
                    Library.TCN_MINOR_VERSION + "." + Library.TCN_PATCH_VERSION;
            if (useOpenSSLTrust) {
                /*
                 * OpenSSL checks the client certificate against the CRL.
                 * Tomcat Native 1.2.16 and earlier never apply the CRL
                 * (BZ 62094) and 1.2.17 to 1.2.21 can crash the JVM once a CRL
                 * is configured (BZ 63500).
                 */
                Assume.assumeTrue("Tomcat Native " + nativeVersion +
                        " does not support CRLs", isNativeVersionAtLeast(1, 2, 22));
            } else {
                /*
                 * The trust manager created from the trust store checks the
                 * client certificate against the CRL. The CRL is still passed
                 * to Tomcat Native, which can crash the JVM with 1.2.17 to
                 * 1.2.21 (BZ 63500).
                 */
                Assume.assumeTrue("Tomcat Native " + nativeVersion +
                        " can crash when a CRL is configured",
                        !isNativeVersionAtLeast(1, 2, 17) || isNativeVersionAtLeast(1, 2, 22));
            }
        }
        if (!apr) {
            Assert.assertTrue(connector.setProperty("sslImplementationName",
                    sslImplementationName));
        }
    }


    private static boolean isNativeVersionAtLeast(int major, int minor, int patch) {
        int nativeMajor = Library.TCN_MAJOR_VERSION;
        int nativeMinor = Library.TCN_MINOR_VERSION;
        int nativePatch = Library.TCN_PATCH_VERSION;
        if (nativeMajor != major) {
            return nativeMajor > major;
        }
        if (nativeMinor != minor) {
            return nativeMinor > minor;
        }
        return nativePatch >= patch;
    }


    private void startAndCheckConnector() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        tomcat.start();
        Assert.assertEquals(LifecycleState.STARTED, tomcat.getConnector().getState());
        if (useOpenSSL) {
            // Ensure the OpenSSL context was successfully initialised
            Long openSslContext =
                    tomcat.getConnector().findSslHostConfigs()[0].getOpenSslContext();
            Assert.assertNotNull(openSslContext);
            Assert.assertTrue(openSslContext.longValue() != 0);
        }
    }


    private static void configureClient(String clientPem) throws Exception {
        KeyStore keyStore = KeyStore.getInstance(KeyStore.getDefaultType());
        keyStore.load(null, null);
        keyStore.setKeyEntry("client", loadPrivateKey(clientPem), JKS_PASS.toCharArray(),
                loadCertificates(clientPem));
        KeyManagerFactory kmf =
                KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keyStore, JKS_PASS.toCharArray());

        SSLContext sc = SSLContext.getInstance(Constants.SSL_PROTO_TLSv1_2);
        sc.init(kmf.getKeyManagers(), TesterSupport.getTrustManagers(), null);
        HttpsURLConnection.setDefaultSSLSocketFactory(sc.getSocketFactory());
    }


    private static Certificate[] loadCertificates(String path) throws Exception {
        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        List<byte[]> blocks = readPemBlocks(path, "CERTIFICATE");
        Certificate[] certificates = new Certificate[blocks.size()];
        for (int i = 0; i < certificates.length; i++) {
            certificates[i] = factory.generateCertificate(new ByteArrayInputStream(blocks.get(i)));
        }
        Assert.assertTrue(path, certificates.length > 0);
        return certificates;
    }


    private static PrivateKey loadPrivateKey(String path) throws Exception {
        // The test keys are unencrypted PKCS#8 RSA keys
        List<byte[]> blocks = readPemBlocks(path, "PRIVATE KEY");
        Assert.assertEquals(path, 1, blocks.size());
        return KeyFactory.getInstance("RSA").generatePrivate(
                new PKCS8EncodedKeySpec(blocks.get(0)));
    }


    private static List<byte[]> readPemBlocks(String path, String type) throws IOException {
        String begin = "-----BEGIN " + type + "-----";
        String end = "-----END " + type + "-----";
        List<byte[]> blocks = new ArrayList<>();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                new FileInputStream(new File(path)), StandardCharsets.US_ASCII))) {
            StringBuilder content = null;
            String line;
            while ((line = reader.readLine()) != null) {
                line = line.trim();
                if (line.equals(begin)) {
                    content = new StringBuilder();
                } else if (line.equals(end)) {
                    if (content != null) {
                        blocks.add(Base64.decodeBase64(content.toString()));
                    }
                    content = null;
                } else if (content != null) {
                    content.append(line);
                }
            }
        }
        return blocks;
    }
}
